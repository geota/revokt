// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.SetProperty
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File
import java.security.MessageDigest

/** Every message is a remediation instruction, never a bare rule name (CONTRIBUTING §3). */
private fun fail(message: String): Nothing = throw GradleException(message)

/** Spec §3.1 item 1: each POM declares exactly the module's licence. Reads the generated `pom-default.xml` files. */
abstract class VerifyPomLicensesTask : DefaultTask() {
    @get:Input
    abstract val expectedLicense: Property<String>

    @get:Internal
    abstract val rootDir: DirectoryProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val poms: ConfigurableFileCollection

    @TaskAction
    fun verify() {
        val files = poms.files.filter { it.isFile }
        if (files.isEmpty()) fail("verifyPomLicenses: no generated POM found; run the generatePomFileFor* tasks first (maven-publish must be applied).")
        val expected = expectedLicense.get()
        for (pom in files) {
            val names = Regex("<license>\\s*<name>([^<]+)</name>", RegexOption.MULTILINE).findAll(pom.readText()).map { it.groupValues[1].trim() }.toList()
            if (names != listOf(expected)) {
                fail(
                    "verifyPomLicenses: ${pom.relativeTo(rootDir.get().asFile)} declares licences $names, expected exactly [$expected]. " +
                        "The licence is derived from the module name in Conventions.licenseOf (CONTRIBUTING §3 \"Licensing\"); " +
                        "do not add a <license> block by hand.",
                )
            }
        }
    }
}

/**
 * Spec §6.5 "Seed archive" and §3 "Data artifacts": a seed jar holds exactly `META-INF/MANIFEST.MF`, the data licence
 * text as [DataArtifacts.LICENSE_ENTRY], and the channel's `revokt/seed-<channel>.zip` (plus their directory entries).
 * The archive is **stored** and byte-equal to the [zip] the job wrote, so its SHA-256 is the attested archive's; the
 * manifest's [DataArtifacts.LICENSE_ATTRIBUTE] and the licence entry are exactly [DataArtifacts.LICENSE]; no class file,
 * no other resource.
 */
abstract class VerifySeedJarTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val jar: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val zip: RegularFileProperty

    @get:Input
    abstract val channel: Property<String>

    @TaskAction
    fun verify() {
        val found = problems(jar.get().asFile, zip.get().asFile, channel.get())
        if (found.isNotEmpty()) fail("verifySeedJar: ${jar.get().asFile.name}:\n" + found.joinToString("\n") { "  - $it" })
    }

    internal companion object {
        fun problems(
            jar: File,
            zip: File,
            channel: String,
        ): List<String> {
            val resource = DataArtifacts.resource(channel)
            val allowed = setOf("META-INF/", "META-INF/MANIFEST.MF", DataArtifacts.LICENSE_ENTRY, "revokt/", resource)
            val out = ArrayList<String>()
            java.util.zip.ZipFile(jar).use { z ->
                val names = z.entries().toList().map { it.name }
                if (names.size != names.toSet().size) out += "a duplicate entry in $names"
                val extra = names.filterNot { it in allowed }
                if (extra.isNotEmpty()) out += "entries $extra: a seed jar holds only the manifest, the licence and $resource"
                val manifest = z.getEntry("META-INF/MANIFEST.MF")?.let { e -> z.getInputStream(e).use { java.util.jar.Manifest(it) } }
                val declared = manifest?.mainAttributes?.getValue(DataArtifacts.LICENSE_ATTRIBUTE)
                if (manifest == null) {
                    out += "no META-INF/MANIFEST.MF"
                } else if (declared != DataArtifacts.LICENSE) {
                    out += "the manifest's ${DataArtifacts.LICENSE_ATTRIBUTE} is '$declared', not the data licence text (spec §3)"
                }
                val licence = z.getEntry(DataArtifacts.LICENSE_ENTRY)?.let { e -> z.getInputStream(e).use { it.readBytes() } }
                if (licence?.decodeToString()?.trim() != DataArtifacts.LICENSE) {
                    out += "${DataArtifacts.LICENSE_ENTRY} is not the data licence text (spec §3)"
                }
                val entry = z.getEntry(resource)
                if (entry == null) {
                    out += "no $resource, which SeedSource.bundled() resolves for $channel"
                } else {
                    if (entry.method != java.util.zip.ZipEntry.STORED) out += "$resource is deflated: store it (entryCompression = STORED)"
                    val bytes = z.getInputStream(entry).use { it.readBytes() }
                    if (!bytes.contentEquals(zip.readBytes())) out += "$resource differs from ${zip.name}, the archive the job wrote"
                }
            }
            return out
        }
    }
}

/**
 * Spec §3 "Dependency scopes": Okio and revokt-clubcard are `implementation` (never in an api variant); kotlinx-coroutines
 * is `api` in revokt-engine; revokt-engine is `api` in revokt-jsse; OkHttp, Ktor and bcprov appear only in their own binding; dev.cel
 * only in revokt-cel, as `implementation`; nothing under native/ or the upki
 * engine is reachable from a published module; JMH and kotlinx-benchmark stay in the unpublished benchmark source set
 * (#146): neither declared as a dependency or a constraint on a published variant, nor named in a generated POM or Gradle
 * module file (the BOM's included).
 */
abstract class VerifyDependencyScopesTask : DefaultTask() {
    @get:Input
    abstract val projectName: Property<String>

    /** `group:name` of every dependency declared on the api variants (apiElements / jvmApiElements). */
    @get:Input
    abstract val apiDependencies: SetProperty<String>

    /** `group:name` of every dependency declared on the runtime variants. */
    @get:Input
    abstract val runtimeDependencies: SetProperty<String>

    /** `group:name` of every dependency constraint on the api and runtime variants (a BOM's are all constraints). */
    @get:Input
    abstract val constraints: SetProperty<String>

    /** The publications' generated POMs and Gradle module files, which carry constraints and platforms as published. */
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val publicationFiles: ConfigurableFileCollection

    init {
        constraints.convention(emptySet())
    }

    @TaskAction
    fun verify() {
        val name = projectName.get()
        val api = apiDependencies.get()
        val all = api + runtimeDependencies.get()

        val neverApi = listOf("com.squareup.okio:okio", "dev.revokt:revokt-clubcard")
        for (d in neverApi) {
            if (d in api) fail("verifyDependencyScopes: $d is an api dependency of $name; make it implementation (spec §3 \"Dependency scopes\": Okio internal only, MPL containment).")
        }
        val celApi = api.filter { it.startsWith("dev.cel:") }
        if (celApi.isNotEmpty()) fail("verifyDependencyScopes: $celApi is an api dependency of $name; make it implementation (spec §3 \"Dependency scopes\": no CEL type in revokt's API).")
        if (name == "revokt-engine" && "org.jetbrains.kotlinx:kotlinx-coroutines-core" !in api && all.any { it.startsWith("org.jetbrains.kotlinx:kotlinx-coroutines") }) {
            fail("verifyDependencyScopes: kotlinx-coroutines-core must be api in revokt-engine (it appears in public signatures, spec §3).")
        }
        if (name == "revokt-jsse" && "dev.revokt:revokt-engine" !in api) {
            fail("verifyDependencyScopes: revokt-engine must be api in revokt-jsse (its types cross the builder signatures, spec §3 \"Dependency scopes\"); declare api(project(\":revokt-engine\")).")
        }
        val bindingOnly = mapOf(
            "com.squareup.okhttp3:" to "revokt-okhttp",
            "io.ktor:" to "revokt-ktor",
            "io.netty:" to "revokt-netty",
            "org.bouncycastle:" to "revokt-bc",
            "dev.cel:" to "revokt-cel",
        )
        for ((prefix, owner) in bindingOnly) {
            val offenders = all.filter { it.startsWith(prefix) }
            if (offenders.isNotEmpty() && !name.startsWith(owner)) {
                fail("verifyDependencyScopes: $name depends on $offenders; that client belongs only in $owner* (spec §3).")
            }
        }
        val forbidden = all.filter { it.startsWith("dev.revokt:revokt-engine-upki") || it.startsWith("dev.revokt:revokt-oracle") }
        if (forbidden.isNotEmpty()) fail("verifyDependencyScopes: $name reaches a CI-only oracle or engine $forbidden; oracles are tools, never shipped (CONTRIBUTING §3).")
        // JMH is GPL-2.0 with the Classpath Exception; security.yml waives its licence check by package on the
        // condition this rule enforces: it never reaches a published variant, POM or module file (#146).
        val benchmarkOnly = (all + constraints.get()).filter { isBenchmarkOnly(it) }
        if (benchmarkOnly.isNotEmpty()) {
            fail("verifyDependencyScopes: $name's published variants declare $benchmarkOnly; JMH and kotlinx-benchmark belong only in the unpublished benchmark source set (#146).")
        }
        val published = publicationFiles.files.filter { f -> f.isFile && BENCHMARK_ONLY.any { f.readText().contains(it) } }
        if (published.isNotEmpty()) {
            fail("verifyDependencyScopes: ${published.map { it.name }} of $name name JMH or kotlinx-benchmark; they belong only in the unpublished benchmark source set (#146).")
        }
    }

    private companion object {
        /** The coordinates prefixes of the benchmark-only dependencies, as `group:name` and as published text. */
        val BENCHMARK_ONLY = listOf("org.openjdk.jmh", "kotlinx-benchmark")

        fun isBenchmarkOnly(coordinates: String): Boolean =
            coordinates.startsWith("org.openjdk.jmh:") || coordinates.startsWith("org.jetbrains.kotlinx:kotlinx-benchmark")
    }
}

/** Spec §3.1 item 3: MPL-2.0 headers only inside the clubcard port package tree. */
abstract class VerifyHeaderLocationsTask : DefaultTask() {
    /** Source files only (build outputs excluded by the plugin's file tree), so no implicit task dependencies arise. */
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: ConfigurableFileCollection

    @get:Internal
    abstract val rootDir: DirectoryProperty

    @TaskAction
    fun verify() {
        val rootDir = rootDir.get().asFile
        val allowed = Regex("""^revokt-clubcard/src/[^/]+/kotlin/.*/port/.*\.kt$""")
        val offenders = sources.files.asSequence()
            .filter { it.isFile }
            // REUSE-IgnoreStart
            .filter { it.useLines { lines -> lines.take(5).any { l -> l.contains("SPDX-License-Identifier: MPL-2.0") } } }
            // REUSE-IgnoreEnd
            .map { it.relativeTo(rootDir).path.replace(File.separatorChar, '/') }
            .filterNot { allowed.matches(it) }
            .toList()
        if (offenders.isNotEmpty()) {
            fail(
                "verifyHeaderLocations: MPL-2.0 header outside the port tree: $offenders. " +
                    "Only 1:1 translations under revokt-clubcard/src/*/kotlin/**/port/** carry MPL-2.0 (spec §3.1 item 3); " +
                    "glue under …clubcard.api and everything else is Apache-2.0.",
            )
        }
    }
}

/** corpus/ always matches corpus/manifest.sha256; an external corpus (build/corpus) when `-Prevokt.corpus` names it. */
abstract class VerifyCorpusManifestTask : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val corpusDir: DirectoryProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val manifest: RegularFileProperty

    @get:InputDirectory
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val externalCorpus: DirectoryProperty

    /** `gradle/corpus-pin.properties`: the revokt-corpus tag and the SHA-256 of its manifest. */
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val corpusPin: RegularFileProperty

    @get:Internal
    abstract val rootDir: DirectoryProperty

    @TaskAction
    fun verify() {
        verifyDir(corpusDir.get().asFile, manifest.get().asFile)
        if (externalCorpus.isPresent) {
            val ext = externalCorpus.get().asFile
            val extManifest = File(ext, "manifest.sha256")
            if (!extManifest.isFile) fail("verifyCorpusManifest: ${ext.path} has no manifest.sha256; the corpus checkout is incomplete (docs/dev/corpus.md).")
            val pin = java.util.Properties().apply { corpusPin.get().asFile.reader().use(::load) }
            val pinned = pin.getProperty("manifest.sha256")?.trim().orEmpty()
            if (!Regex("[0-9a-f]{64}").matches(pinned)) fail("verifyCorpusManifest: gradle/corpus-pin.properties has no valid manifest.sha256 (64 lower-case hex digits).")
            if (sha256(extManifest) != pinned) {
                fail(
                    "verifyCorpusManifest: ${ext.path}/manifest.sha256 is not the one gradle/corpus-pin.properties pins " +
                        "(tag ${pin.getProperty("tag")}): check out that tag, or admit the new one in a PR that updates the pin.",
                )
            }
            verifyDir(ext, extManifest)
        }
    }

    private fun verifyDir(dir: File, manifestFile: File) {
        val expected = manifestFile.readLines().filter { it.isNotBlank() && !it.startsWith("#") }
            .associate { line -> line.substringAfter("  ").trim() to line.substringBefore("  ").trim() }
        // Only the root's manifest, README.md and a checkout's .git are not corpus data; the same names deeper are.
        val actual = corpusFiles(dir).associate { it.relativeTo(dir).path.replace(File.separatorChar, '/') to sha256(it) }
        val missing = expected.keys - actual.keys
        val unlisted = actual.keys - expected.keys
        val changed = expected.filter { (k, v) -> actual[k] != null && actual[k] != v }.keys
        if (missing.isNotEmpty() || unlisted.isNotEmpty() || changed.isNotEmpty()) {
            fail(
                "verifyCorpusManifest: ${dir.toRelativeStringOrNull(rootDir.get().asFile) ?: dir.path} disagrees with its manifest " +
                    "(missing=$missing unlisted=$unlisted changed=$changed). Corpora are data admitted through docs/dev/corpus.md: " +
                    "regenerate the manifest with `./gradlew writeCorpusManifest` only in a PR that admits the entries.",
            )
        }
    }

    private fun sha256(file: File): String = MessageDigest.getInstance("SHA-256").digest(file.readBytes()).joinToString("") { "%02x".format(it) }
}

/** The files of a corpus directory a manifest covers: all but the root's `manifest.sha256`, `README.md` and `.git`. */
internal fun corpusFiles(dir: File): Sequence<File> {
    val skipped = setOf("manifest.sha256", "README.md", ".git").map { File(dir, it) }.toSet()
    return dir.walkTopDown().onEnter { it !in skipped }.filter { it.isFile && it !in skipped }
}

private fun File.toRelativeStringOrNull(base: File): String? = runCatching { relativeTo(base).path }.getOrNull()

/** Writes corpus/manifest.sha256 from the files present; run only in a PR that admits entries (docs/dev/corpus.md). */
abstract class WriteCorpusManifestTask : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val corpusDir: DirectoryProperty

    @get:org.gradle.api.tasks.OutputFile
    abstract val manifest: RegularFileProperty

    @TaskAction
    fun write() {
        val dir = corpusDir.get().asFile
        val lines = corpusFiles(dir)
            .map { f -> MessageDigest.getInstance("SHA-256").digest(f.readBytes()).joinToString("") { "%02x".format(it) } + "  " + f.relativeTo(dir).path.replace(File.separatorChar, '/') }
            .sorted().toList()
        manifest.get().asFile.writeText("# sha256  path   (relative to corpus/; regenerated only in a PR that admits entries, docs/dev/corpus.md)\n" + lines.joinToString("") { it + "\n" })
    }
}

/**
 * Resolves every resolvable configuration of its own project so `--write-locks` sees the property-gated ones
 * (purity, native, ci). Per project, because Gradle forbids cross-project resolution from a task action; the root
 * `resolveAndLockAll` aggregates them. Run with `--no-configuration-cache`.
 */
abstract class ResolveAndLockAllTask : DefaultTask() {
    @TaskAction
    fun resolveAll() {
        var count = 0
        project.configurations.filter { it.isCanBeResolved }.forEach { c ->
            runCatching { c.resolve() }.onSuccess { count++ }
                .onFailure { logger.info("resolveAndLockAll: ${project.path}:${c.name} did not resolve: ${it.message}") }
        }
        logger.lifecycle("resolveAndLockAll: ${project.path} resolved $count configurations; run with --write-locks to persist them.")
    }
}

/**
 * The §9.2 version matrix is one file (`gradle/oracle-matrix.properties`, CONTRIBUTING §6): the CI `check` matrix runs
 * exactly its JDKs, the nightly replays its EA JDK, its Conscrypt keys are the catalog versions the build wires, the
 * roll rule holds, the nightly's upki-release job reads the upki pins from it (spec §3.2), the committed upki index
 * golden was recorded at the upki pin, and the Android emulator matrix's pins (#384) are well formed, run CONTRIBUTING
 * §6's API levels and the AOSP userdebug variant (spec §11), and are what the nightly's android jobs read.
 */
abstract class VerifyOracleMatrixTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val matrix: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val ci: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val nightly: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val catalog: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val upkiIndex: RegularFileProperty

    @TaskAction
    fun verify() {
        val found = problems(
            matrix.get().asFile.readText(),
            ci.get().asFile.readText(),
            nightly.get().asFile.readText(),
            catalog.get().asFile.readText(),
            upkiIndex.get().asFile.readText(),
        )
        if (found.isNotEmpty()) fail("verifyOracleMatrix:\n" + found.joinToString("\n") { "  - $it" })
    }

    /** Every way the five files disagree, each with what to change. */
    internal fun problems(
        matrixText: String,
        ciText: String,
        nightlyText: String,
        catalogText: String,
        upkiIndexText: String,
    ): List<String> {
        val props = java.util.Properties().apply { load(matrixText.reader()) }
        fun list(key: String) = props.getProperty(key)?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
        val out = ArrayList<String>()
        val jdks = list("jdk")
        val checkJob = section(ciText, Regex("""^  check:\s*$"""), Regex("""^  [A-Za-z0-9_-]+:\s*$"""))
        val ciJdks = Regex("""jdk:\s*"(\d+)"""").findAll(checkJob).map { it.groupValues[1] }.toSet()
        if (ciJdks != jdks.toSet()) out += "ci.yml's check matrix runs JDKs $ciJdks, the matrix names ${jdks.toSet()}: make them equal"
        if (Conventions.JDK_RELEASE.toString() !in jdks) out += "the matrix drops JDK ${Conventions.JDK_RELEASE}, the bytecode target: keep it (roll rule)"
        val ea = props.getProperty("jdk.ea")?.trim().orEmpty()
        val highest = jdks.mapNotNull { it.toIntOrNull() }.maxOrNull() ?: 0
        if ((ea.toIntOrNull() ?: 0) <= highest) out += "jdk.ea '$ea' is not above the matrix's highest JDK $highest: roll it to the next release"
        val needles = listOf(Regex("""java-version:\s*"$ea-ea""""), Regex("""-Prevokt\.testJdk=$ea(?!\d)"""), Regex("""JAVA_HOME_${ea}_X64"""))
        for (needle in needles) {
            if (!needle.containsMatchIn(nightlyText)) out += "nightly.yml's ea-replay does not use JDK $ea-ea (no `${needle.pattern}`): set its setup-java, -Prevokt.testJdk and JAVA_HOME"
        }
        val versions = section(catalogText, Regex("""^\[versions]\s*$"""), Regex("""^\["""))
        val keys = Regex("""^([A-Za-z0-9-]+)\s*=""", RegexOption.MULTILINE).findAll(versions).map { it.groupValues[1] }.toSet()
        val conscrypt = list("conscrypt")
        val missing = conscrypt - keys
        if (missing.isNotEmpty()) out += "$missing are not gradle/libs.versions.toml versions: add them to the catalog"
        if (conscrypt != WIRED_CONSCRYPT) out += "the matrix's Conscrypt keys are $conscrypt, the build wires $WIRED_CONSCRYPT (jvmTest, jvmTestConscryptPrevious in revokt-engine/build.gradle.kts): change both together"
        for (pin in UPKI_PINS) {
            val value = props.getProperty(pin.key)?.trim().orEmpty()
            if (!pin.shape.matches(value)) out += "the matrix's ${pin.key} pin '$value' is not ${pin.shapeName}: pin ${pin.what} (spec §3.2, Appendix A)"
        }
        val upki = props.getProperty("upki")?.trim().orEmpty()
        val recorded = Regex("""written by rustls/upki ([^\s']+)'s""").find(upkiIndexText)?.groupValues?.get(1)
        if (recorded != upki) out += "upki-index.tsv records rustls/upki ${recorded ?: "(no provenance line)"}, the upki pin is '$upki': re-record the index golden (sh native/revokt-oracle/record-upki-index.sh)"
        val upkiJob = section(nightlyText, Regex("""^  upki-release:\s*$"""), Regex("""^  [A-Za-z0-9_-]+:\s*$"""))
        if (upkiJob.isBlank()) {
            out += "nightly.yml has no upki-release job: add it (it keeps an issue open while a rustls/upki release or C2SP upki-revocation tag is newer than the pins)"
        } else {
            // The pin() definition itself, not a comment or an error message that names the file.
            val reader = Regex("""^\s*pin\(\)\s*\{[^#\n]*\sgradle/oracle-matrix\.properties(?![\w.-])""", RegexOption.MULTILINE)
            if (!reader.containsMatchIn(upkiJob)) out += "nightly.yml's upki-release has no pin() that reads gradle/oracle-matrix.properties: read the pins from it"
            for (key in UPKI_PINS.map { it.key }) {
                if (!Regex("""\bpin ${Regex.escape(key)}(?![\w.-])""").containsMatchIn(upkiJob)) out += "nightly.yml's upki-release does not read the $key pin (no `pin $key`): read it from the matrix"
            }
            val script = upkiJob.lines().filterNot { Regex("""^\s*(- )?uses:""").containsMatchIn(it) }.joinToString("\n")
            val literals = Regex("""(?<![\w.])v\d+\.\d+\.\d+(?![\w.])""").findAll(script).map { it.value }.toSet()
            if (literals.isNotEmpty()) out += "nightly.yml's upki-release names $literals outside its action pins: the pins live only in the matrix, read them from it"
        }
        out += androidProblems(props, nightlyText)
        return out
    }

    /**
     * The emulator matrix (CONTRIBUTING §6, DECISIONS D13): `android.emulator=<file>,<sha256>` and
     * `android.image.<name>=<api>,<tag>,<file>,<sha256>`, which `.github/scripts/android_images.sh` reads for the nightly.
     */
    private fun androidProblems(
        props: java.util.Properties,
        nightlyText: String,
    ): List<String> {
        val out = ArrayList<String>()
        val emulator = props.getProperty("android.emulator")?.trim().orEmpty()
        if (!ANDROID_EMULATOR.matches(emulator)) out += "the matrix's android.emulator '$emulator' is not emulator-linux_x64-<build>.zip,<sha256>: pin the emulator by file and SHA-256"
        val images = props.stringPropertyNames().filter { it.startsWith(ANDROID_IMAGE) }.sorted().associate { key ->
            key.removePrefix(ANDROID_IMAGE) to ANDROID_IMAGE_VALUE.matchEntire(props.getProperty(key).trim())
        }
        if (images.isEmpty()) out += "the matrix has no android.image.<name> pins: pin the emulator matrix's system images (CONTRIBUTING §6)"
        for ((name, match) in images) {
            if (!ANDROID_NAME.matches(name)) out += "the image name '$name' is not [A-Za-z0-9-]+: rename android.image.$name"
            if (match == null) {
                out += "android.image.$name is not <api>,<tag>,sys-img/<dir>/x86_64-<…>.zip,<sha256>: pin the image by revision and SHA-256"
                continue
            }
            // Google's repository serves a tag's images from sys-img/<tag>/, and the AOSP `default` tag's from sys-img/android/.
            val (tag, dir) = match.groupValues[2] to match.groupValues[3]
            val wantDir = if (tag == AOSP_TAG) AOSP_DIR else tag
            if (dir != wantDir) out += "android.image.$name names the tag '$tag' and a file under sys-img/$dir/: Google serves that tag from sys-img/$wantDir/"
        }
        fun api(match: MatchResult?) = match?.groupValues?.get(1)?.toIntOrNull()
        val floor = Conventions.ANDROID_MIN_SDK
        val below = images.values.mapNotNull(::api).filter { it < floor }
        if (below.isNotEmpty()) out += "the emulator matrix runs API $below, below the minSdk $floor: drop it"
        val levels = images.filterKeys { !it.endsWith(USERDEBUG) }.values.mapNotNull(::api).toSortedSet()
        if (levels != ANDROID_APIS) out += "the emulator matrix's user-build images run API $levels, CONTRIBUTING §6 names $ANDROID_APIS: change both together"
        val userdebug = images.filterKeys { it.endsWith(USERDEBUG) }
        if (userdebug.size != 1 || userdebug.values.single()?.groupValues?.get(2) != AOSP_TAG) {
            out += "the emulator matrix needs exactly one <api>$USERDEBUG image on the AOSP '$AOSP_TAG' tag (spec §11), it has ${userdebug.keys}"
        }
        if (!Regex("""\.github/scripts/android_images\.sh images""").containsMatchIn(nightlyText)) {
            out += "nightly.yml's android matrix is not read from the matrix (no `.github/scripts/android_images.sh images`): read it from the matrix"
        }
        return out
    }

    /** The lines after the one matching [start], up to the next one matching [end]; empty when [start] matches none. */
    private fun section(
        text: String,
        start: Regex,
        end: Regex,
    ): String {
        val lines = text.lines()
        val from = lines.indexOfFirst { start.matches(it) }.takeIf { it >= 0 } ?: return ""
        val rest = lines.drop(from + 1)
        return rest.takeWhile { !end.containsMatchIn(it) }.joinToString("\n")
    }

    private companion object {
        /** The catalog keys revokt-engine/build.gradle.kts wires (jvmTest, jvmTestConscryptPrevious); change both together. */
        val WIRED_CONSCRYPT = listOf("conscrypt", "conscrypt-previous")

        const val ANDROID_IMAGE = "android.image."
        const val USERDEBUG = "-userdebug"
        const val AOSP_TAG = "default"
        const val AOSP_DIR = "android"

        /** The emulator matrix's API levels, CONTRIBUTING §6 (minSdk 28 first, B53); change both together. */
        val ANDROID_APIS = sortedSetOf(28, 31, 34, 36)
        val ANDROID_NAME = Regex("""[A-Za-z0-9-]+""")
        val ANDROID_EMULATOR = Regex("""emulator-linux_x64-\d+\.zip,[0-9a-f]{64}""")
        val ANDROID_IMAGE_VALUE = Regex("""(\d+),([a-z_]+),sys-img/([a-z_]+)/x86_64-[A-Za-z0-9_.-]+\.zip,[0-9a-f]{64}""")

        /** The second engine's pins (spec §3.2, Appendix A); the nightly's upki-release reads them. */
        val UPKI_PINS = listOf(
            UpkiPin("upki", Regex("""v\d+\.\d+\.\d+"""), "a vX.Y.Z tag", "the rustls/upki git tag of its latest GitHub release"),
            UpkiPin("upki-revocation", Regex("""v\d+\.\d+\.\d+"""), "a vX.Y.Z tag", "the C2SP upki-revocation/* tag the C2SP reader conforms to"),
            UpkiPin("upki-revocation.commit", Regex("""[0-9a-f]{40}"""), "a 40-hex commit", "the commit that upki-revocation tag points at"),
        )

        /** A pin of gradle/oracle-matrix.properties: its [key], the [shape] its value must match ([shapeName]) and [what] it pins. */
        class UpkiPin(
            val key: String,
            val shape: Regex,
            val shapeName: String,
            val what: String,
        )
    }
}
