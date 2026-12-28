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
 * `friendPaths` to `revokt-engine` so it checks its files with the engine's own loaders (`DenylistFile.parse`, `DistrustFile.parse`).
 *
 * None of these is part of `check` (they reach Chromium's Gitiles, crates.io and GitHub):
 * - `writeDenylist`: the job, on Temurin 21, writes `build/denylist/` ([DataArtifacts.DENYLIST_OUTPUTS]); it needs
 *   `-Prevokt.denylistVersion=YYYY.MM.DD`, takes the last release's jar as `-Prevokt.previousDenylistJar=<absolute path>`
 *   when there is one (a blank value is refused), takes `-Prevokt.denylistAllowRemoval=<hex,...>` when the maintainer
 *   releases a list that drops exactly those entries (B173), and is never up to date;
 * - `denylistJar`: the jar an app bundles, holding the files, stored, as `revokt/denylist.json` and
 *   `revokt/distrust.json`, the job's `META-INF/LICENSE-DATA`, the manifest, and nothing else;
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
        history: File,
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
            listOf("--history", history.absolutePath) +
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
            val history = layout.projectDirectory.file(DataArtifacts.DISTRUST_HISTORY)
            val write =
                tasks.register<DenylistExec>("writeDenylist") {
                    description = "Reads Chromium's main, rustls-webpki's newest release and NSS's master, verifies and writes the denylist and the distrust dates (network; never in check)."
                    group = "revokt"
                    javaLauncher.set(launcher)
                    classpath = main.runtimeClasspath
                    mainClass.set(JOB_MAIN)
                    outputDir.set(layout.buildDirectory.dir("denylist"))
                    val out = outputDir
                    argumentProviders.add(
                        CommandLineArgumentProvider { jobArgs(version.orNull, previous.orNull, allowRemoval.orNull, out.get().asFile, history.asFile) },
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
                    inputs.file(history).withPropertyName("history")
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
                                "--history",
                                history.asFile.absolutePath,
                            )
                        },
                    )
                }
            val testJar = denylistJar("testDenylistJar", writeTest.flatMap { it.outputDir }, TEST_VERSION, "test-denylist-jar")
            val verifyTest = verifyDenylistJar("verifyTestDenylistJar", testJar, writeTest.flatMap { it.outputDir }, TEST_VERSION)
            tasks.named<Test>("test") {
                inputs.dir(corpus).withPropertyName("corpus")
                inputs.file(history).withPropertyName("history")
                systemProperty("revokt.distrustHistory", history.asFile.absolutePath)
                systemProperty("revokt.denylistCorpus", corpus.asFile.absolutePath)
            }
            tasks.named("check") { dependsOn(verifyTest) }
        }

    /**
     * The denylist jar: the job's `denylist.json` and `distrust.json` stored under `revokt/`, its `LICENSE-DATA` as
     * `META-INF/LICENSE-DATA`, the manifest naming the inputs' licences, no timestamps, a fixed entry order.
     */
    private fun Project.denylistJar(
        name: String,
        dir: Provider<Directory>,
        version: String,
        directory: String,
    ): TaskProvider<Jar> =
        tasks.register<Jar>(name) {
            description = "Packs ${DataArtifacts.DENYLIST_RESOURCE} and ${DataArtifacts.DISTRUST_RESOURCE} (onecrl.md §3)."
            group = "revokt"
            archiveFileName.set("${DataArtifacts.DENYLIST_NAME}-$version.jar")
            destinationDirectory.set(layout.buildDirectory.dir(directory))
            from(dir.map { listOf(it.file(DataArtifacts.DENYLIST_FILE), it.file(DataArtifacts.DISTRUST_FILE)) }) { into(DataArtifacts.DENYLIST_RESOURCE.substringBeforeLast('/')) }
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
            description = "The denylist jar holds exactly the manifest, the licences and the stored files the job wrote (onecrl.md §3)."
            group = "verification"
            this.jar.set(jar.flatMap { it.archiveFile })
            written.set(dir)
            this.version.set(version)
        }
}

/**
 * onecrl.md §3 "The artifact" and docs/attestation/denylist-v2.md: the denylist jar holds exactly the manifest (its
 * [DataArtifacts.LICENSE_ATTRIBUTE] [DataArtifacts.DENYLIST_LICENSE]), `META-INF/LICENSE-DATA`, `revokt/denylist.json` and
 * `revokt/distrust.json` (plus their directory entries), the files stored; the licence and the files are the job's bytes
 * ([written]); the denylist's `date` is [version] and the distrust dates' is that or earlier (a run that keeps the last
 * release's); and the job's predicate names that version, those entries and their SHA-256.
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
        /** One data file of the jar: its [bytes], and its object when it is strict JSON. */
        private class DataFile(
            val bytes: ByteArray,
            val json: Map<*, *>?,
        )

        /** The entry [resource], stored and the bytes the job wrote ([written]), or null when there is none; adds to [out]. */
        private fun stored(
            jar: java.util.zip.ZipFile,
            resource: String,
            written: File,
            out: MutableList<String>,
        ): DataFile? {
            val entry = jar.getEntry(resource)
            if (entry == null) {
                out += "no $resource"
                return null
            }
            val bytes = jar.getInputStream(entry).use { it.readBytes() }
            if (entry.method != java.util.zip.ZipEntry.STORED) out += "$resource is deflated: store it (entryCompression = STORED)"
            if (!written.isFile || !bytes.contentEquals(written.readBytes())) out += "$resource differs from the file the job wrote"
            val json = parse(bytes) as? Map<*, *>
            if (json == null) out += "$resource is not strict JSON (one object, no duplicate member)"
            return DataFile(bytes, json)
        }

        @Suppress("CyclomaticComplexMethod", "LongMethod") // One flat list of the jar's clauses.
        fun problems(
            jar: File,
            outputs: File,
            version: String,
            pins: Map<String, String> = DataArtifacts.DENYLIST_LICENCE_PINS,
        ): List<String> {
            val resource = DataArtifacts.DENYLIST_RESOURCE
            val allowed = setOf("META-INF/", "META-INF/MANIFEST.MF", DataArtifacts.LICENSE_ENTRY, "revokt/", resource, DataArtifacts.DISTRUST_RESOURCE)
            val out = ArrayList<String>()
            java.util.zip.ZipFile(jar).use { z ->
                val names = z.entries().toList().map { it.name }
                if (names.size != names.toSet().size) out += "a duplicate entry in $names"
                val extra = names.filterNot { it in allowed }
                if (extra.isNotEmpty()) out += "entries $extra: a denylist jar holds only the manifest, the licences, $resource and ${DataArtifacts.DISTRUST_RESOURCE}"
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
                val file = stored(z, resource, File(outputs, DataArtifacts.DENYLIST_FILE), out)
                val dates = stored(z, DataArtifacts.DISTRUST_RESOURCE, File(outputs, DataArtifacts.DISTRUST_FILE), out)
                if (file != null && dates != null) {
                    val inputs = listOf(file, dates).flatMap { it.json?.get("inputs") as? List<*> ?: emptyList<Any>() }
                    out += licenceProblems(licence ?: ByteArray(0), pins, version, inputs)
                    if (file.json?.get("date") != version) out += "$resource's date is '${file.json?.get("date")}', not the version $version"
                    val date = dates.json?.get("date") as? String
                    if (date == null || date > version) out += "${DataArtifacts.DISTRUST_RESOURCE}'s date is '$date', after the version $version"
                    out += predicateProblems(File(outputs, DataArtifacts.DENYLIST_PREDICATE_FILE), file, dates, version)
                }
            }
            return out
        }

        /** docs/attestation/denylist-v2.md: the fields of the job's predicate [predicate], each the files' own. */
        private fun predicateProblems(
            predicate: File,
            file: DataFile,
            dates: DataFile,
            version: String,
        ): List<String> {
            val p =
                predicate.takeIf { it.isFile }?.readBytes()?.let { parse(it) } as? Map<*, *>
                    ?: return listOf("no predicate the job wrote that is strict JSON (one object, no duplicate member)")
            val described = setOf("file", "inputs", "entries")
            val fields = described + setOf("version", "denylistFormat", "distrust")
            val distrust = p["distrust"] as? Map<*, *> ?: emptyMap<Any, Any>()
            val distrustFields = described + setOf("distrustFormat", "date")
            return listOfNotNull(
                "the predicate's fields are ${p.keys}, not $fields".takeIf { p.keys != fields },
                "the predicate's distrust fields are ${distrust.keys}, not $distrustFields".takeIf { distrust.keys != distrustFields },
                "the predicate's version is '${p["version"]}', not $version".takeIf { p["version"] != version },
                "the predicate's denylistFormat is not the file's".takeIf { p["denylistFormat"] != file.json?.get("denylistFormat") },
                "the predicate's distrustFormat is not the file's".takeIf { distrust["distrustFormat"] != dates.json?.get("distrustFormat") },
                "the predicate's distrust date is not the file's".takeIf { distrust["date"] != dates.json?.get("date") },
            ) + described(p, "predicate's", file, DataArtifacts.DENYLIST_RESOURCE, "spkiSha256") +
                described(distrust, "predicate's distrust", dates, DataArtifacts.DISTRUST_RESOURCE, "anchors")
        }

        /** What [fields] say of [file], the entry [resource] whose entries are its member [list]. */
        private fun described(
            fields: Map<*, *>,
            whose: String,
            file: DataFile,
            resource: String,
            list: String,
        ): List<String> {
            val sha = MessageDigest.getInstance("SHA-256").digest(file.bytes).joinToString("") { "%02x".format(it) }
            val count = (file.json?.get(list) as? List<*>)?.size
            return listOfNotNull(
                "the $whose file is not {name: $resource, sha256: the entry's}".takeIf { fields["file"] != mapOf("name" to resource, "sha256" to sha) },
                "the $whose inputs are not the file's".takeIf { file.json == null || fields["inputs"] != file.json["inputs"] },
                // An exact integer: StrictJson refuses a fraction, and the count is compared unnarrowed.
                "the $whose entries is not the file's entry count"
                    .takeIf { count == null || fields["entries"] != java.math.BigInteger.valueOf(count.toLong()) },
            )
        }

        /**
         * `LICENSE-DATA`, read whole: the preamble naming [version], then each input's exact heading (the commit or
         * version the files' `inputs` name, the licence the manifest declares, the section's length), then that many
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
            val preamble = "revokt-denylist $version holds SHA-256 hashes of the SubjectPublicKeyInfos these inputs list,\nand the dates NSS gives some of them, each under its licence below.\n\n"
            if (!text.startsWith(preamble)) return listOf("$entry does not start with the preamble for $version")
            val named = inputs.orEmpty().filterIsInstance<Map<*, *>>()
            val chromium = named.firstOrNull { it["name"] == "chromium" }?.get("commit")
            val webpki = named.firstOrNull { it["name"] == "rustls-webpki" }?.get("version")
            val nss = named.firstOrNull { it["name"] == "nss" }?.get("commit")
            val sections =
                listOf(
                    Triple("chromium", "", "chromium $chromium, net/cert/cert_verify_proc_blocklist.inc (kSPKIBlockList), under BSD-3-Clause, LICENSE ("),
                    Triple("rustls-webpki", "\n", "rustls-webpki $webpki, src/verify_cert.rs (DISTRUSTED_SPKIS), under ISC, LICENSE ("),
                    Triple("nss", "\n", "nss $nss, lib/ckfw/builtins/certdata.txt (CKA_NSS_SERVER_DISTRUST_AFTER), under MPL-2.0, COPYING ("),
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
