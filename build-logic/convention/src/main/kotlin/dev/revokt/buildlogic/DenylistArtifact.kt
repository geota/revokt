// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import io.gitlab.arturbosch.detekt.Detekt
import io.gitlab.arturbosch.detekt.extensions.DetektExtension
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.Project
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.api.file.Directory
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.Provider
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.JavaExec
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.SourceSetContainer
import org.gradle.api.tasks.TaskAction
import org.gradle.api.tasks.TaskProvider
import org.gradle.api.tasks.bundling.Jar
import org.gradle.api.tasks.bundling.ZipEntryCompression
import org.gradle.api.tasks.testing.Test
import org.gradle.jvm.toolchain.JavaLanguageVersion
import org.gradle.jvm.toolchain.JavaToolchainService
import org.gradle.jvm.toolchain.JvmVendorSpec
import org.gradle.kotlin.dsl.configure
import org.gradle.kotlin.dsl.dependencies
import org.gradle.kotlin.dsl.getByType
import org.gradle.kotlin.dsl.named
import org.gradle.kotlin.dsl.register
import org.gradle.kotlin.dsl.withType
import org.gradle.process.CommandLineArgumentProvider
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile
import org.jlleitschuh.gradle.ktlint.KtlintExtension
import java.io.File
import java.security.MessageDigest

/** A [JavaExec] that writes the denylist job's outputs ([DataArtifacts.DENYLIST_OUTPUTS]) to [outputDir]. */
abstract class DenylistExec : JavaExec() {
    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty
}

/**
 * `data-artifact` on the denylist project ([DataArtifacts.DENYLIST_PROJECT]; onecrl.md §3 "The artifact", B152): the
 * build of the `revokt-denylist` data artifact. The project's `main` source set is the job's entry, compiled with
 * `friendPaths` to `revokt-engine` so it checks its file with the engine's own loader (`DenylistFile.parse`).
 *
 * None of these is part of `check` (they reach Chromium's Gitiles and crates.io):
 * - `writeDenylist`: the job, on Temurin 21, writes `build/denylist/` ([DataArtifacts.DENYLIST_OUTPUTS]); it needs
 *   `-Prevokt.denylistVersion=YYYY.MM.DD`, takes the last release's jar as `-Prevokt.previousDenylistJar=<absolute path>`
 *   when there is one (a blank value is refused), takes `-Prevokt.denylistAllowRemoval=<hex,...>` when the maintainer
 *   releases a list that drops exactly those entries (B173), and is never up to date;
 * - `denylistJar`: the jar an app bundles, holding the file, stored, as `revokt/denylist.json`, the job's
 *   `META-INF/LICENSE-DATA`, the manifest, and nothing else;
 * - `verifyDenylistJar` ([VerifyDenylistJarTask]).
 *
 * In `check`, with no network: the same chain over the recorded inputs in `corpus/denylist` (`writeTestDenylist`,
 * `testDenylistJar`, `verifyTestDenylistJar`). No Maven publication: the jar is a GitHub release asset with attestations,
 * as a seed is, which release-seed.yml attaches.
 */
internal object DenylistArtifact {
    private const val JOB_MAIN = "dev.revokt.denylist.DenylistMainKt"
    private const val TEST_JOB_MAIN = "dev.revokt.denylist.FixtureDenylistMainKt"
    private const val UNSET_VERSION = "unset"

    /** The version the check path writes: the day the recorded inputs were read (references.md). */
    private const val TEST_VERSION = "2026.12.06"

    /**
     * `writeDenylist`'s arguments. The previous jar must be an absolute path: a relative one would resolve against
     * data/denylist, and a blank one is refused, never read as "no previous release" (only omitting the property means
     * the first release). An allowed removal must name entries.
     */
    internal fun jobArgs(
        version: String?,
        previous: String?,
        allowRemoval: String?,
        out: File,
    ): List<String> {
        val v = version ?: throw GradleException("writeDenylist needs -P${DataArtifacts.DENYLIST_VERSION_PROPERTY}=YYYY.MM.DD, the run's UTC date (onecrl.md §3).")
        if (previous != null && (previous.isBlank() || !File(previous).isAbsolute)) {
            throw GradleException(
                "-P${DataArtifacts.PREVIOUS_DENYLIST_PROPERTY} must be the previous jar's absolute path, not '$previous'; omit it only for the first release.",
            )
        }
        if (allowRemoval != null && allowRemoval.isBlank()) {
            throw GradleException("-P${DataArtifacts.DENYLIST_ALLOW_REMOVAL_PROPERTY} must name the dropped entries; omit it otherwise.")
        }
        return listOf("--version", v, "--out", out.absolutePath, "--licence-pins", DataArtifacts.licencePins()) +
            (previous?.let { listOf("--previous", it) } ?: emptyList()) +
            (allowRemoval?.let { listOf("--allow-removal", it) } ?: emptyList())
    }

    fun apply(project: Project): Unit =
        with(project) {
            val engine =
                { configuration: String ->
                    configurations.named(configuration).map { c ->
                        c.incoming
                            .artifactView {
                                componentFilter { it is ProjectComponentIdentifier && it.projectPath == DataArtifacts.ENGINE_PROJECT }
                            }.files
                    }
                }
            tasks.named<KotlinCompile>("compileKotlin") { friendPaths.from(engine("compileClasspath")) }
            tasks.named<KotlinCompile>("compileTestKotlin") { friendPaths.from(engine("testCompileClasspath")) }
            // The job's classes are never packed: the jar an app bundles is denylistJar.
            tasks.named("jar") { enabled = false }
            extensions.configure<KtlintExtension> {
                version.set(VersionCatalog.ktlint(project))
                android.set(false)
            }
            extensions.configure<DetektExtension> {
                buildUponDefaultConfig = true
                config.setFrom(rootProject.layout.projectDirectory.file("detekt.yml"))
                baseline = null
            }
            tasks.named("check") {
                dependsOn(tasks.withType<Detekt>().matching { !it.name.startsWith("detektBaseline") && it.name != "detektGenerateConfig" })
            }
            dependencies {
                "detektPlugins"(Conventions.DETEKT_RULES)
                constraints {
                    add("ktlint", "ch.qos.logback:logback-core:1.5.34") { because("GHSA-jhq6-gfmj-v8fx, GHSA-p47f-322f-whfh, GHSA-qqpg-mvqg-649v") }
                    add("ktlint", "ch.qos.logback:logback-classic:1.5.34") { because("keeps logback-classic aligned with logback-core") }
                }
            }
            tasks.withType<Test>().configureEach {
                useJUnitPlatform()
                configureTestLogging(project, this)
            }
            // The parsers' Jazzer targets replay their inputs in check, and fuzz.yml fuzzes them nightly (#573). The inputs
            // sit outside src/test/resources, where Jazzer would write a finding; fuzz.yml collects it from the module directory.
            extensions.getByType<SourceSetContainer>().getByName("test").resources.srcDir("src/fuzz/resources")

            val launcher =
                extensions.getByType<JavaToolchainService>().launcherFor {
                    languageVersion.set(JavaLanguageVersion.of(Conventions.JDK_BUILD))
                    vendor.set(JvmVendorSpec.ADOPTIUM)
                }
            val sourceSets = extensions.getByType<SourceSetContainer>()
            val main = sourceSets.getByName("main")
            val test = sourceSets.getByName("test")
            val version = providers.gradleProperty(DataArtifacts.DENYLIST_VERSION_PROPERTY)
            val previous = providers.gradleProperty(DataArtifacts.PREVIOUS_DENYLIST_PROPERTY)
            val allowRemoval = providers.gradleProperty(DataArtifacts.DENYLIST_ALLOW_REMOVAL_PROPERTY)
            val write =
                tasks.register<DenylistExec>("writeDenylist") {
                    description = "Reads Chromium's main and rustls-webpki's newest release, verifies and writes the denylist (network; never in check)."
                    group = "revokt"
                    javaLauncher.set(launcher)
                    classpath = main.runtimeClasspath
                    mainClass.set(JOB_MAIN)
                    outputDir.set(layout.buildDirectory.dir("denylist"))
                    val out = outputDir
                    argumentProviders.add(
                        CommandLineArgumentProvider { jobArgs(version.orNull, previous.orNull, allowRemoval.orNull, out.get().asFile) },
                    )
                    outputs.upToDateWhen { false }
                    outputs.cacheIf { false }
                    notCompatibleWithConfigurationCache("fetches from the network at execution; never cached")
                }
            val jarVersion = version.getOrElse(UNSET_VERSION)
            val jar = denylistJar("denylistJar", write.flatMap { it.outputDir }, jarVersion, "denylist-jar")
            verifyDenylistJar("verifyDenylistJar", jar, write.flatMap { it.outputDir }, jarVersion)

            // The check path: the same tasks over the recorded inputs, no network.
            val corpus = rootProject.layout.projectDirectory.dir("corpus/denylist")
            val writeTest =
                tasks.register<DenylistExec>("writeTestDenylist") {
                    description = "Writes the denylist from the recorded inputs in corpus/denylist (no network)."
                    group = "verification"
                    javaLauncher.set(launcher)
                    classpath = test.runtimeClasspath
                    mainClass.set(TEST_JOB_MAIN)
                    inputs.dir(corpus).withPropertyName("corpus")
                    outputDir.set(layout.buildDirectory.dir("test-denylist"))
                    val out = outputDir
                    argumentProviders.add(
                        CommandLineArgumentProvider {
                            listOf(
                                "--corpus",
                                corpus.asFile.absolutePath,
                                "--version",
                                TEST_VERSION,
                                "--out",
                                out.get().asFile.absolutePath,
                                "--licence-pins",
                                DataArtifacts.licencePins(),
                            )
                        },
                    )
                }
            val testJar = denylistJar("testDenylistJar", writeTest.flatMap { it.outputDir }, TEST_VERSION, "test-denylist-jar")
            val verifyTest = verifyDenylistJar("verifyTestDenylistJar", testJar, writeTest.flatMap { it.outputDir }, TEST_VERSION)
            tasks.named<Test>("test") {
                inputs.dir(corpus).withPropertyName("corpus")
                systemProperty("revokt.denylistCorpus", corpus.asFile.absolutePath)
            }
            tasks.named("check") { dependsOn(verifyTest) }
        }

    /**
     * The denylist jar: the job's `denylist.json` stored as `revokt/denylist.json`, its `LICENSE-DATA` as
     * `META-INF/LICENSE-DATA`, the manifest naming the inputs' licences, no timestamps, a fixed entry order.
     */
    private fun Project.denylistJar(
        name: String,
        dir: Provider<Directory>,
        version: String,
        directory: String,
    ): TaskProvider<Jar> =
        tasks.register<Jar>(name) {
            description = "Packs the denylist as ${DataArtifacts.DENYLIST_RESOURCE} (onecrl.md §3)."
            group = "revokt"
            archiveFileName.set("${DataArtifacts.DENYLIST_NAME}-$version.jar")
            destinationDirectory.set(layout.buildDirectory.dir(directory))
            from(dir.map { it.file(DataArtifacts.DENYLIST_FILE) }) { into(DataArtifacts.DENYLIST_RESOURCE.substringBeforeLast('/')) }
            from(dir.map { it.file(DataArtifacts.DENYLIST_LICENSE_FILE) }) { into(DataArtifacts.LICENSE_ENTRY.substringBeforeLast('/')) }
            manifest {
                attributes(
                    mapOf(
                        DataArtifacts.LICENSE_ATTRIBUTE to DataArtifacts.DENYLIST_LICENSE,
                        "Implementation-Title" to DataArtifacts.DENYLIST_NAME,
                        "Implementation-Version" to version,
                    ),
                )
            }
            entryCompression = ZipEntryCompression.STORED
            isPreserveFileTimestamps = false
            isReproducibleFileOrder = true
        }

    private fun Project.verifyDenylistJar(
        name: String,
        jar: TaskProvider<Jar>,
        dir: Provider<Directory>,
        version: String,
    ): TaskProvider<VerifyDenylistJarTask> =
        tasks.register<VerifyDenylistJarTask>(name) {
            description = "The denylist jar holds exactly the manifest, the licences and the stored file the job wrote (onecrl.md §3)."
            group = "verification"
            this.jar.set(jar.flatMap { it.archiveFile })
            written.set(dir)
            this.version.set(version)
        }
}

/**
 * onecrl.md §3 "The artifact" and docs/attestation/denylist-v1.md: the denylist jar holds exactly the manifest (its
 * [DataArtifacts.LICENSE_ATTRIBUTE] [DataArtifacts.DENYLIST_LICENSE]), `META-INF/LICENSE-DATA` and
 * `revokt/denylist.json` (plus their directory entries), the file stored; the licence and the file are the job's bytes
 * ([written]); the file's `date` is [version]; and the job's predicate names that version, that entry and its SHA-256.
 */
abstract class VerifyDenylistJarTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val jar: RegularFileProperty

    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val written: DirectoryProperty

    @get:Input
    abstract val version: Property<String>

    @TaskAction
    fun verify() {
        val found = problems(jar.get().asFile, written.get().asFile, version.get())
        if (found.isNotEmpty()) throw GradleException("verifyDenylistJar: ${jar.get().asFile.name}:\n" + found.joinToString("\n") { "  - $it" })
    }

    internal companion object {
        @Suppress("CyclomaticComplexMethod", "LongMethod") // One flat list of the jar's clauses.
        fun problems(
            jar: File,
            outputs: File,
            version: String,
            pins: Map<String, String> = DataArtifacts.DENYLIST_LICENCE_PINS,
        ): List<String> {
            val resource = DataArtifacts.DENYLIST_RESOURCE
            val allowed = setOf("META-INF/", "META-INF/MANIFEST.MF", DataArtifacts.LICENSE_ENTRY, "revokt/", resource)
            val out = ArrayList<String>()
            java.util.zip.ZipFile(jar).use { z ->
                val names = z.entries().toList().map { it.name }
                if (names.size != names.toSet().size) out += "a duplicate entry in $names"
                val extra = names.filterNot { it in allowed }
                if (extra.isNotEmpty()) out += "entries $extra: a denylist jar holds only the manifest, the licences and $resource"
                val manifest = z.getEntry("META-INF/MANIFEST.MF")?.let { e -> z.getInputStream(e).use { java.util.jar.Manifest(it) } }
                val declared = manifest?.mainAttributes?.getValue(DataArtifacts.LICENSE_ATTRIBUTE)
                if (manifest == null) {
                    out += "no META-INF/MANIFEST.MF"
                } else if (declared != DataArtifacts.DENYLIST_LICENSE) {
                    out += "the manifest's ${DataArtifacts.LICENSE_ATTRIBUTE} is '$declared', not '${DataArtifacts.DENYLIST_LICENSE}'"
                }
                val licence = z.getEntry(DataArtifacts.LICENSE_ENTRY)?.let { e -> z.getInputStream(e).use { it.readBytes() } }
                val written = File(outputs, DataArtifacts.DENYLIST_LICENSE_FILE).takeIf { it.isFile }?.readBytes()
                if (licence == null || written == null || licence.isEmpty() || !licence.contentEquals(written)) {
                    out += "${DataArtifacts.LICENSE_ENTRY} is not the inputs' licences the job wrote"
                }
                val entry = z.getEntry(resource)
                val bytes = entry?.let { e -> z.getInputStream(e).use { it.readBytes() } }
                if (entry == null || bytes == null) {
                    out += "no $resource"
                } else {
                    if (entry.method != java.util.zip.ZipEntry.STORED) out += "$resource is deflated: store it (entryCompression = STORED)"
                    val file = File(outputs, DataArtifacts.DENYLIST_FILE).takeIf { it.isFile }?.readBytes()
                    if (file == null || !bytes.contentEquals(file)) out += "$resource differs from the file the job wrote"
                    val json = parse(bytes) as? Map<*, *>
                    out += licenceProblems(licence ?: ByteArray(0), pins, version, json?.get("inputs") as? List<*>)
                    if (json == null) out += "$resource is not strict JSON (one object, no duplicate member)"
                    if (json?.get("date") != version) out += "$resource's date is '${json?.get("date")}', not the version $version"
                    out += predicateProblems(File(outputs, DataArtifacts.DENYLIST_PREDICATE_FILE), bytes, json, version)
                }
            }
            return out
        }

        /**
         * docs/attestation/denylist-v1.md: the predicate holds exactly its five fields, each the jar's: `version` the
         * version and the file's `date`, `denylistFormat` the file's, `file` the entry and its SHA-256, `inputs` the
         * file's member for member, `entries` the file's entry count.
         */
        private fun predicateProblems(
            predicate: File,
            file: ByteArray,
            json: Map<*, *>?,
            version: String,
        ): List<String> {
            val p =
                predicate.takeIf { it.isFile }?.let { parse(it.readBytes()) } as? Map<*, *>
                    ?: return listOf("no predicate the job wrote that is strict JSON (one object, no duplicate member)")
            val sha = MessageDigest.getInstance("SHA-256").digest(file).joinToString("") { "%02x".format(it) }
            val fields = setOf("version", "denylistFormat", "file", "inputs", "entries")
            val count = (json?.get("spkiSha256") as? List<*>)?.size
            return listOfNotNull(
                "the predicate's fields are ${p.keys}, not $fields".takeIf { p.keys != fields },
                "the predicate's version is '${p["version"]}', not $version".takeIf { p["version"] != version },
                "the predicate's denylistFormat is not the file's".takeIf { json == null || p["denylistFormat"] != json["denylistFormat"] },
                "the predicate's file is not {name: ${DataArtifacts.DENYLIST_RESOURCE}, sha256: the entry's}"
                    .takeIf { p["file"] != mapOf("name" to DataArtifacts.DENYLIST_RESOURCE, "sha256" to sha) },
                "the predicate's inputs are not the file's".takeIf { json == null || p["inputs"] != json["inputs"] },
                // An exact integer: StrictJson refuses a fraction, and the count is compared unnarrowed.
                "the predicate's entries is not the file's entry count"
                    .takeIf { count == null || p["entries"] != java.math.BigInteger.valueOf(count.toLong()) },
            )
        }

        /**
         * `LICENSE-DATA`, read whole: the preamble naming [version], then each input's exact heading (the commit or
         * version the file's `inputs` name, the licence the manifest declares, the section's length), then that many
         * bytes, which hash to the licence the maintainer pinned ([pins], [DataArtifacts.DENYLIST_LICENCE_PINS] in a
         * build), and nothing after the last.
         */
        private fun licenceProblems(
            bytes: ByteArray,
            pins: Map<String, String>,
            version: String,
            inputs: List<*>?,
        ): List<String> {
            val entry = DataArtifacts.LICENSE_ENTRY
            // ISO-8859-1 maps each byte to one char, so text offsets are byte offsets.
            val text = String(bytes, Charsets.ISO_8859_1)
            val preamble = "revokt-denylist $version holds SHA-256 hashes of the SubjectPublicKeyInfos these inputs list,\neach under its licence below.\n\n"
            if (!text.startsWith(preamble)) return listOf("$entry does not start with the preamble for $version")
            val named = inputs.orEmpty().filterIsInstance<Map<*, *>>()
            val chromium = named.firstOrNull { it["name"] == "chromium" }?.get("commit")
            val webpki = named.firstOrNull { it["name"] == "rustls-webpki" }?.get("version")
            val sections =
                listOf(
                    Triple("chromium", "", "chromium $chromium, net/cert/cert_verify_proc_blocklist.inc (kSPKIBlockList), under BSD-3-Clause, LICENSE ("),
                    Triple("rustls-webpki", "\n", "rustls-webpki $webpki, src/verify_cert.rs (DISTRUSTED_SPKIS), under ISC, LICENSE ("),
                )
            val out = ArrayList<String>()
            var at = preamble.length
            for ((name, separator, heading) in sections) {
                val head = Regex(Regex.escape(separator + heading) + """([0-9]{1,9}) bytes\):\n\n""").matchAt(text, at)
                    ?: return out + "$entry: $name's heading is not the one the job writes for the file's inputs"
                val start = head.range.last + 1
                val length = head.groupValues[1].toInt()
                // Compared with what remains, never added to the offset first, so no length can wrap.
                if (length > bytes.size - start) return out + "$entry: $name's section runs past the entry"
                val sha = MessageDigest.getInstance("SHA-256").digest(bytes.copyOfRange(start, start + length)).joinToString("") { "%02x".format(it) }
                if (sha != pins[name]) out += "$entry: $name's licence is not the pinned one (pinned ${pins[name]}, read $sha)"
                at = start + length
            }
            if (at != bytes.size) out += "$entry: text after the last licence"
            return out
        }

        @Suppress("TooGenericExceptionCaught") // Anything unparsable is a problem to report, never a crash.
        private fun parse(bytes: ByteArray): Any? =
            try {
                StrictJson.parse(bytes)
            } catch (e: Exception) {
                null
            }
    }
}
