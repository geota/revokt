// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import kotlinx.benchmark.gradle.JvmBenchmarkTarget
import kotlinx.kover.gradle.plugin.dsl.CoverageUnit
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinJvmCompile
import java.util.Properties

plugins {
    id("revokt.kmp-library")
    // The per-handshake benchmarks (#146): the jvmBenchmark compilation below, never published.
    id("org.jetbrains.kotlinx.benchmark")
    // API-28 safety for Android consumers (CONTRIBUTING §3): the jvm main and benchmark compilations against
    // gummy-bears-api-28, on check, as revokt.jvm-library does for the jvm modules (#555 review: URLEncoder's Charset
    // overload is API 33).
    id("ru.vyarus.animalsniffer")
}

dependencies { "signature"("${libs.gummy.bears.api28.get()}@signature") }

// Only the shipped jvm code and the benchmarks: the -Prevokt.native jvmOracle compilation uses Java 22's java.lang.foreign
// and is never published (#555 follow-up review).
animalsniffer { defaultTargets("jvmMain", "jvmBenchmark") }

kotlin {
    // This module declares @RevoktInternalApi (spec §3.1 item 4), so its own code opts in throughout: the output types'
    // builders, @RevoktInternalApi for revokt-testing's factories (spec testing.md), are called all over it.
    compilerOptions { optIn.add("dev.revokt.RevoktInternalApi") }
    sourceSets {
        commonMain.dependencies {
            implementation(project(":revokt-clubcard"))
            implementation(libs.okio)
            api(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            implementation(libs.kotlin.test)
        }
        jvmTest.dependencies {
            implementation(libs.kotlin.test.junit5)
            implementation(project.dependencies.platform(libs.junit.bom))
            implementation(libs.junit.jupiter)
            implementation(libs.jazzer.junit)
            implementation(libs.conscrypt.openjdk.uber)
            // The walker test kit (spec §3 revokt-testing, #391), without a second copy of this module's own jar.
            implementation(project(":revokt-testing")) { exclude(group = "dev.revokt", module = "revokt-engine") }
            runtimeOnly(libs.junit.platform.launcher)
        }
        // The kit's generator and mutations are @RevoktTestingApi; every test here may use them. src/platformView holds the
        // §9.2 platform view both the JVM replay and revokt-android's instrumented tier compile (#386): the Java field
        // normalisation and the recording an emulator image's CertificateFactoryReplayTest writes.
        jvmTest {
            languageSettings.optIn("dev.revokt.RevoktTestingApi")
            kotlin.srcDir("src/platformView/kotlin")
        }
    }
}

val corpus: File? = providers.gradleProperty("revokt.corpus").orNull?.let { rootProject.file(it) }

// The replay's recording hooks (native/*/record-goldens.sh) pass their output paths through, and
// `-Drevokt.storeModel.seed=<n>` replays one seed of StoreModelTest.
tasks.withType<Test>().configureEach {
    val passed =
        listOf(
            "revokt.writeProducerInputs",
            "revokt.writeRecords",
            "revokt.writeOracleInputs",
            "revokt.writeSctInputs",
            "revokt.storeModel.seed",
            "revokt.writeSeedFixture",
        )
    for (name in passed) {
        providers.systemProperty(name).orNull?.let { systemProperty(name, it) }
    }
    // The zlint pin test reads the pin: go.mod is an input, so a bump that touches only go.mod re-runs it, and its
    // path reaches the test without entering the cache key.
    jvmArgumentProviders.add(ZlintGoMod(rootProject.file("native/zlint-oracle/go.mod")))
    // Oracle 2 (Conscrypt) loads its JNI library; JDK 24+ warn and a later release blocks it without this (JDK 17+).
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    // Oracle 1 is the test JDK, whose patch can change an outcome; Gradle keys a toolchain by its language version only,
    // so a cached result from another patch would stand in for this one.
    inputs.property("testJavaRuntimeVersion", javaLauncher.map { it.metadata.javaRuntimeVersion })
    inputs.property("testJavaVendor", javaLauncher.map { it.metadata.vendor })
    // The committed fixture generation, whose filters' index maps the producer SPKI check covers (spec §9.2).
    jvmArgumentProviders.add(ClubcardCorpus(rootProject.file("corpus/clubcard")))
    // The §6.5 filter allocation replay reads the clubcard module's committed decoder fuzz inputs too.
    jvmArgumentProviders.add(
        ClubcardDecoderFuzzInputs(
            rootProject.file(
                "revokt-clubcard/src/jvmTest/resources/dev/revokt/clubcard/api/ClubcardDecoderFuzzTestInputs",
            ),
        ),
    )
    // The committed production CRLSet CRX (crlset.md, test-plan "M2 CRLSet rows").
    jvmArgumentProviders.add(CrlSetCorpus(rootProject.file("corpus/crlset")))
    // Firefox's bundled OneCRL list at cac25a6 (onecrl.md §2 fixture (oc6)).
    jvmArgumentProviders.add(OneCrlCorpus(rootProject.file("corpus/onecrl")))
    // BoringSSL's Merkle Tree CA and certificate (test-plan "M5 step A").
    jvmArgumentProviders.add(MtcCorpus(rootProject.file("corpus/mtc")))
    // The large corpus (docs/dev/corpus.md): `-Prevokt.corpus=<checkout>` adds its inputs, goldens and records to the
    // replay. Its tree is an input; its path reaches the tests without entering the cache key.
    corpus?.let {
        jvmArgumentProviders.add(CorpusDir(it, fileTree(it) { exclude(".git", ".git/**") }))
        // About 178 000 more inputs (x509-limbo, the issuer corpus, the CT seed), their goldens held in memory,
        // packed (#490). Measured on revokt-corpus v7, JDK 21: about 2.3 GB live for most of the run. A 3g run
        // passes, its fullest full GC leaving 2.65 GB (the Conscrypt and JDK replay tests), so 4g keeps about 1.3 GB
        // above the peak. The JVM's RSS peaked at 4.7 GB on macOS (8.7 GB with the 8g heap before #490).
        maxHeapSize = "4g"
    }
}

// Spec §9.1 harness: a fuzzing run (JAZZER_FUZZ set, as Jazzer reads it; fuzz.yml) gets -Xmx256m, so the JVM stays under
// the -rss_limit_mb=2560 the workflow passes.
val jazzerFuzz = providers.environmentVariable("JAZZER_FUZZ").orNull?.lowercase()
if (jazzerFuzz == "1" || jazzerFuzz == "true" || jazzerFuzz == "yes") {
    tasks.named<Test>("jvmTest") { maxHeapSize = "256m" }
}

// Spec §9.2 Acceptance and CONTRIBUTING "Coverage": Kover branch coverage of each parser package of at least 90 % over
// the committed tests (jvmTest), part of `check`: the certificate parser, the C2SP index reader (#86), the CRLite
// generation (#90), the JSON tokenizer and canonical JSON (#92), the content-signature payload and raw-to-DER
// conversion (#125) with the CRX3 verifier (#531) and, under the parser's floor, the seed archive reader (#138), the
// shared zip reader, the CRLSet archive and file (#531), the bundled denylist's file and loader (#525), the CT log records, the OneCRL
// records (#523) and the intermediates records, bundle and preload DER (#529). The path walker, the store, the updater
// and the fetch layer have floors a little under their measured branch coverage (#161: walker 98.96 %, store 94.26 % at
// f2c54fc; #212: update 90.66 %, fetch 95.87 % at 22b2191, as koverVerify computes it). The floors may only be raised.
kover {
    currentProject {
        createVariant("parser") { add("jvm") }
        createVariant("c2sp") { add("jvm") }
        createVariant("crlite") { add("jvm") }
        createVariant("json") { add("jvm") }
        createVariant("verify") { add("jvm") }
        createVariant("walker") { add("jvm") }
        createVariant("store") { add("jvm") }
        createVariant("update") { add("jvm") }
        createVariant("fetch") { add("jvm") }
    }
    reports {
        variant("parser") {
            filters {
                includes {
                    packages(
                        "dev.revokt.engine.parse",
                        "dev.revokt.engine.seed.parse",
                        "dev.revokt.engine.zip",
                        "dev.revokt.engine.crlset",
                        "dev.revokt.engine.ct",
                        "dev.revokt.engine.denylist",
                        "dev.revokt.engine.distrust",
                        "dev.revokt.engine.onecrl",
                        "dev.revokt.engine.preload",
                    )
                }
            }
            verify { rule("parser package branch coverage") { minBound(90, CoverageUnit.BRANCH) } }
        }
        variant("c2sp") {
            filters { includes { packages("dev.revokt.engine.c2sp") } }
            verify { rule("c2sp package branch coverage") { minBound(90, CoverageUnit.BRANCH) } }
        }
        variant("crlite") {
            filters {
                includes {
                    packages("dev.revokt.engine.crlite")
                    classes("dev.revokt.KotlinRevocationEngine", "dev.revokt.KotlinRevocationEngine$*")
                }
            }
            verify { rule("crlite package and engine branch coverage") { minBound(90, CoverageUnit.BRANCH) } }
        }
        variant("json") {
            filters { includes { packages("dev.revokt.engine.json") } }
            verify { rule("json package branch coverage") { minBound(90, CoverageUnit.BRANCH) } }
        }
        variant("verify") {
            filters { includes { packages("dev.revokt.engine.verify") } }
            verify { rule("content-signature package branch coverage") { minBound(90, CoverageUnit.BRANCH) } }
        }
        variant("walker") {
            filters { includes { packages("dev.revokt.engine.walker") } }
            verify { rule("walker package branch coverage") { minBound(98, CoverageUnit.BRANCH) } }
        }
        variant("store") {
            filters { includes { packages("dev.revokt.engine.store") } }
            verify { rule("store package branch coverage") { minBound(93, CoverageUnit.BRANCH) } }
        }
        variant("update") {
            filters { includes { packages("dev.revokt.engine.update") } }
            verify { rule("update package branch coverage") { minBound(90, CoverageUnit.BRANCH) } }
        }
        variant("fetch") {
            filters { includes { packages("dev.revokt.engine.fetch") } }
            verify { rule("fetch package branch coverage") { minBound(95, CoverageUnit.BRANCH) } }
        }
    }
}

tasks.named("check") {
    dependsOn(
        "koverVerifyParser",
        "koverVerifyC2sp",
        "koverVerifyCrlite",
        "koverVerifyJson",
        "koverVerifyVerify",
        "koverVerifyWalker",
        "koverVerifyStore",
        "koverVerifyUpdate",
        "koverVerifyFetch",
    )
}

class CrlSetCorpus(
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val dir: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.crlsetCorpus=${dir.absolutePath}")
}

class OneCrlCorpus(
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val dir: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.onecrlCorpus=${dir.absolutePath}")
}

class MtcCorpus(
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val dir: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.mtcCorpus=${dir.absolutePath}")
}

class ClubcardCorpus(
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val dir: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.clubcardCorpus=${dir.absolutePath}")
}

class ClubcardDecoderFuzzInputs(
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val dir: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.clubcardDecoderFuzzInputs=${dir.absolutePath}")
}

class CorpusDir(
    @get:Internal val dir: File,
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE) val files: FileTree,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.corpus=${dir.absolutePath}")
}

class ZlintGoMod(
    @get:InputFile @get:PathSensitive(PathSensitivity.RELATIVE) val file: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.zlintGoMod=${file.absolutePath}")
}

// The Conscrypt dimension of the §9.2 matrix (gradle/oracle-matrix.properties): jvmTest runs oracle 2 on the catalog's
// `conscrypt`; this task reruns the Conscrypt-dependent tests (and the recording hooks) on `conscrypt-previous`, with that
// uber jar in place of the current one. Part of `check`.
val conscryptPrevious =
    configurations.register("conscryptPrevious") {
        isCanBeConsumed = false
        isCanBeResolved = true
        isTransitive = false
    }
dependencies { add("conscryptPrevious", libs.conscrypt.openjdk.uber.previous) }

// verifyOracleMatrix (build-logic VerificationTasks.kt, WIRED_CONSCRYPT) checks the matrix names exactly the two
// catalog keys this build wires: `conscrypt` (jvmTest) and `conscrypt-previous` (here). Change both together.
val conscryptPreviousTests =
    listOf("ConscryptReplayTest", "RecordsTest", "Oracle3aTest", "ProducerGoldensWriterTest", "JcaPssProvidersTest")

val jvmTestConscryptPrevious =
    tasks.register<Test>("jvmTestConscryptPrevious") {
        description = "The Conscrypt-dependent replay and records on the matrix's previous Conscrypt minor."
        group = "verification"
        val compilation = kotlin.jvm().compilations.getByName("test")
        testClassesDirs = compilation.output.classesDirs
        val withoutConscrypt =
            configurations.named("jvmTestRuntimeClasspath").map { runtime ->
                runtime.incoming
                    .artifactView {
                        componentFilter { !(it is ModuleComponentIdentifier && it.group == "org.conscrypt") }
                    }.files
            }
        classpath = compilation.output.allOutputs + files(withoutConscrypt) + files(conscryptPrevious)
        useJUnitPlatform()
        // Each takes the corpus heap; side by side they and Gradle's daemon outgrow a 16 GB CI runner (#15: v5's 8 GB).
        mustRunAfter(tasks.named("jvmTest"))
        filter { for (name in conscryptPreviousTests) includeTestsMatching("*.$name") }
        val results = reports.junitXml.outputLocation
        val classes = conscryptPreviousTests
        val narrowed =
            gradle.startParameter.taskRequests.any { r -> r.args.any { it == "--tests" || it.startsWith("--tests=") } }
        doLast {
            // A renamed class would drop out of the filter silently: each must have run, unless --tests narrowed it.
            if (!narrowed) {
                val ran =
                    results
                        .get()
                        .asFile
                        .listFiles()
                        .orEmpty()
                        .map { it.name }
                val missing = classes.filter { name -> ran.none { it.endsWith(".$name.xml") } }
                check(missing.isEmpty()) { "jvmTestConscryptPrevious ran no $missing: update its filter" }
            }
        }
    }

tasks.named("check") { dependsOn(jvmTestConscryptPrevious) }

// The matrix's versions, so the records writer prunes oracle entries of versions that have left it.
val oracleMatrix =
    Properties().apply { rootProject.file("gradle/oracle-matrix.properties").reader().use { load(it) } }
val matrixJdks = oracleMatrix.getProperty("jdk").orEmpty()
val matrixConscrypt =
    oracleMatrix
        .getProperty("conscrypt")
        .orEmpty()
        .split(',')
        .map {
            it.trim()
        }.filter { it.isNotEmpty() }
        .joinToString(",") {
            versionCatalogs
                .named("libs")
                .findVersion(it)
                .orElseThrow {
                    GradleException("gradle/oracle-matrix.properties names Conscrypt key '$it', not a catalog version")
                }.requiredVersion
        }
// The emulator images (#386), `<key>=<version>` each: the version is the image's system-image revision, its file under
// sys-img/ without `.zip` (`google_apis_playstore/x86_64-34_r14`), as its recording and its record entries name it.
val matrixAndroid =
    oracleMatrix
        .stringPropertyNames()
        .filter { it.startsWith("android.image.") }
        .sorted()
        .joinToString(",") { name ->
            val file = oracleMatrix.getProperty(name).split(',')[2].trim()
            val version = file.removePrefix("sys-img/").removeSuffix(".zip")
            name.removePrefix("android.image.") + "=" + version
        }
val projectVersion = version.toString()
tasks.withType<Test>().configureEach {
    inputs.file(rootProject.file("gradle/oracle-matrix.properties")).withPathSensitivity(PathSensitivity.RELATIVE)
    systemProperty("revokt.matrixJdks", matrixJdks)
    systemProperty("revokt.matrixConscrypt", matrixConscrypt)
    systemProperty("revokt.matrixAndroid", matrixAndroid)
    // The policy's current minor must be this build's (RevoktPolicyTest; spec §4 flippedIn grace rules).
    systemProperty("revokt.version", projectVersion)
}

// Mutation testing (#215, docs/dev/mutation-testing.md): Pitest over the JVM classes of the critical packages, run by
// `./gradlew :revokt-engine:pitestJvm` and the pitest workflow (dispatch or weekly), never by `check` or a PR. The Gradle
// Pitest plugin does not support Kotlin Multiplatform (it configures only under the `java` plugin), so the task runs
// tools/pitest/PitestRunner.java, a single-file program over pitest-entry's API, on the jvmTest classpath and JVM.
// `-Prevokt.pitest.packages=a,b` narrows it; the report is build/reports/pitest/mutations.xml (and .csv).
val pitest =
    configurations.register("pitest") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }
dependencies {
    add("pitest", libs.pitest.entry)
    add("pitest", libs.pitest.junit5.plugin)
}

val pitestPackages =
    providers
        .gradleProperty("revokt.pitest.packages")
        .orElse("update,store,fetch,verify,walker")
        .map { list -> list.split(',').map { it.trim() }.filter { it.isNotEmpty() } }

val pitestJvm =
    tasks.register<Exec>("pitestJvm") {
        description = "Pitest over the JVM classes of the critical packages (#215); never part of check."
        group = "verification"
        val test = tasks.named<Test>("jvmTest")
        dependsOn("jvmTestClasses")
        // The runtime classpath's jars too, which compiling the tests does not build; not jvmTest, whose run would gate this.
        dependsOn(configurations.named("jvmTestRuntimeClasspath"))
        val tool = pitest
        val runner = rootProject.file("tools/pitest/PitestRunner.java")
        val reportDir = layout.buildDirectory.dir("reports/pitest")
        val argsFile = layout.buildDirectory.file("pitest/args.txt")
        val main = layout.buildDirectory.dir("classes/kotlin/jvm/main")
        val sources = listOf("src/commonMain/kotlin", "src/jvmMain/kotlin").map { layout.projectDirectory.dir(it) }
        inputs.files(tool)
        inputs.file(runner)
        outputs.dir(reportDir)
        // A mutation run is asked for, never cached: its inputs are every class and test of the packages.
        outputs.upToDateWhen { false }
        notCompatibleWithConfigurationCache("assembles its arguments from the jvmTest task at execution")
        doFirst {
            val t = test.get()
            val packages = pitestPackages.get()
            val lines = ArrayList<String>()
            lines += "reportDir=" + reportDir.get().asFile.absolutePath
            lines += "threads=" + (Runtime.getRuntime().availableProcessors() / 2).coerceIn(1, 4)
            for (p in packages) {
                lines += "targetClass=dev.revokt.engine.$p.*"
                lines += "targetTest=dev.revokt.engine.$p.*"
            }
            for (d in sources) lines += "sourceDir=" + d.asFile.absolutePath
            lines += "codePath=" + main.get().asFile.absolutePath
            for (f in t.classpath.files + tool.get().files) lines += "classPath=" + f.absolutePath
            for (a in t.allJvmArgs.filter { it.startsWith("-D") }) lines += "jvmArg=$a"
            lines += "jvmArg=-Xmx2g"
            argsFile.get().asFile.apply {
                parentFile.mkdirs()
                writeText(lines.joinToString("\n", postfix = "\n"))
            }
            executable =
                t.javaLauncher
                    .get()
                    .executablePath.asFile.absolutePath
            args("-cp", tool.get().asPath, runner.absolutePath, argsFile.get().asFile.absolutePath)
        }
    }

// The instrumented tier's replay bundle (#386, test-plan.md CertificateFactoryReplayTest): DeviceBundleWriterTest writes
// the committed corpus, the matrix's emulator images and their recordings into a directory, which revokt-android's test
// APK carries as its `replay/` assets through the consumable `deviceReplayBundle` configuration. Run on demand by the
// Android build (`assembleAndroidTest`), never by `check`.
val deviceReplayDir = layout.buildDirectory.dir("deviceReplay/replay")
val deviceReplayBundle =
    tasks.register<Test>("deviceReplayBundle") {
        description =
            "Writes the instrumented tier's §9.2 replay bundle (the committed corpus and the image recordings)."
        group = "build"
        val compilation = kotlin.jvm().compilations.getByName("test")
        testClassesDirs = compilation.output.classesDirs
        classpath = compilation.output.allOutputs + files(configurations.named("jvmTestRuntimeClasspath"))
        useJUnitPlatform()
        filter { includeTestsMatching("dev.revokt.engine.parse.oracle.DeviceBundleWriterTest") }
        val out = deviceReplayDir
        outputs.dir(out)
        // The output directory is the task's output, not an input: its path reaches the test without entering the key.
        jvmArgumentProviders.add(DeviceReplayOutput(out.get().asFile))
    }

class DeviceReplayOutput(
    @get:Internal val dir: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.writeDeviceBundle=${dir.absolutePath}")
}

configurations.consumable("deviceReplayBundle") {
    description = "The instrumented tier's replay bundle, for revokt-android's test APK (#386)."
    outgoing.artifact(deviceReplayDir) { builtBy(deviceReplayBundle) }
}

// The large corpus's device bundle (#472, test-plan.md CertificateFactoryReplayTest): DeviceLargeBundleWriterTest writes
// the large corpus's inputs in 16 shards and the images' large-corpus recordings from the pinned corpus into
// build/deviceReplay/large, which the nightly android job pushes to the emulator. It needs -Prevokt.corpus, and it is
// run on demand by that job, never by `check` or the APK build: the bundle is too large for the test APK.
tasks.register<Test>("deviceLargeBundle") {
    description = "Writes the large corpus's device bundle for the instrumented tier's replay (#472; -Prevokt.corpus)."
    group = "build"
    val compilation = kotlin.jvm().compilations.getByName("test")
    testClassesDirs = compilation.output.classesDirs
    classpath = compilation.output.allOutputs + files(configurations.named("jvmTestRuntimeClasspath"))
    useJUnitPlatform()
    filter { includeTestsMatching("dev.revokt.engine.parse.oracle.DeviceLargeBundleWriterTest") }
    val out = layout.buildDirectory.dir("deviceReplay/large")
    outputs.dir(out)
    val corpusSet = corpus != null
    doFirst {
        if (!corpusSet) {
            throw GradleException(
                "deviceLargeBundle needs -Prevokt.corpus=<revokt-corpus checkout>",
            )
        }
    }
    jvmArgumentProviders.add(DeviceLargeOutput(out.get().asFile))
}

class DeviceLargeOutput(
    @get:Internal val dir: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.writeDeviceLargeBundle=${dir.absolutePath}")
}

// The per-handshake benchmarks (#146; spec §2 goal 5, test-plan.md "benchmarks"; docs/dev/benchmarks.md): JMH through
// kotlinx-benchmark, over a compilation of their own (src/jvmBenchmark) that sees main's internals and is never
// published: no publication holds it, and verifyDependencyScopes fails a published variant that declares JMH or
// kotlinx-benchmark. Their inputs are the committed honest chains and the corpus's compat generation, copied in as
// resources. `check` compiles them; `./gradlew :revokt-engine:benchmarkBaseline` runs them.
val benchmarkInputs =
    tasks.register<Sync>("benchmarkInputs") {
        description = "The benchmarks' committed inputs: the honest chains and the compat generation (#146)."
        from("src/jvmTest/resources/dev/revokt/engine/parse/certs") {
            include("github.com-*.der", "letsencrypt.org-*.der", "www.google.com-*.der", "www.mozilla.org-*.der")
            into("dev/revokt/bench/chains")
        }
        from(rootProject.file("corpus/clubcard")) {
            include("compat-full/*.filter", "compat-delta/*.filter.delta")
            eachFile { path = "dev/revokt/bench/compat/$name" }
            includeEmptyDirs = false
        }
        into(layout.buildDirectory.dir("benchmarkInputs"))
    }

kotlin {
    jvm {
        val main = compilations.getByName("main")
        compilations.create("benchmark") {
            associateWith(main)
            defaultSourceSet {
                dependencies { implementation(libs.kotlinx.benchmark.runtime) }
                resources.srcDir(benchmarkInputs)
            }
        }
    }
}

// kotlinx-benchmark's source generator for Kotlin/Native and JS benchmarks (KSP and KotlinPoet), which JMH's JVM
// benchmarks never run: emptied, so it adds nothing to resolve, lock or verify.
configurations.named("benchmarkGenerator") { withDependencies { clear() } }

benchmark {
    targets {
        register("jvmBenchmark") { (this as JvmBenchmarkTarget).jmhVersion = libs.versions.jmh.get() }
    }
    // `./gradlew :revokt-engine:benchmark`, JMH's report alone. The mode and unit are each class's (sampled time, which
    // kotlinx-benchmark's configuration cannot set); benchmarkBaseline below is the one command.
    configurations {
        named("main") {
            warmups = 5
            iterations = 5
            iterationTime = 1
            iterationTimeUnit = "s"
            reportFormat = "json"
        }
    }
}

// The one command (docs/dev/benchmarks.md): counts the verifications per honest handshake, runs every benchmark under
// JMH and writes build/reports/benchmarks/baseline.json, perf/baseline.json's schema. `-Prevokt.bench.args="--warmups 1
// --iterations 1"` passes arguments through (Baseline.kt). Never part of `check`, which only builds the benchmarks.
val benchmarkBaseline =
    tasks.register<JavaExec>("benchmarkBaseline") {
        description = "Runs the per-handshake benchmarks and writes build/reports/benchmarks/baseline.json (#146)."
        group = "benchmark"
        mainClass.set("dev.revokt.bench.BaselineKt")
        javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
        val out = layout.buildDirectory.file("reports/benchmarks/baseline.json")
        outputs.file(out)
        outputs.upToDateWhen { false }
        args("--out", out.get().asFile.absolutePath, "--version", projectVersion)
        providers
            .gradleProperty("revokt.bench.args")
            .orNull
            ?.let { args(it.trim().split(Regex("\\s+"))) }
    }

// kotlinx-benchmark registers its tasks in an afterEvaluate of its own, which runs before this one.
afterEvaluate {
    val benchmarkJar = tasks.named<AbstractArchiveTask>("jvmBenchmarkBenchmarkJar")
    // The compilation's own output beside the jar: kotlinx-benchmark chooses what goes into the jar while the build is
    // configured, and leaves out a directory that is not there yet, so in a clean checkout Baseline.kt and the benchmarks'
    // inputs are not in it (#671).
    val benchmarkOutput =
        kotlin
            .jvm()
            .compilations
            .getByName("benchmark")
            .output.allOutputs
    benchmarkBaseline.configure {
        classpath(
            benchmarkJar.flatMap { it.archiveFile },
            benchmarkOutput,
            configurations.named("jvmBenchmarkRuntimeClasspath"),
        )
    }
    tasks.named("check") { dependsOn(benchmarkJar) }
}

// The Panama binding of native/revokt-oracle (spec §9.1 "Harness": differential oracles in process; #118, DECISIONS
// B112): a jvm compilation `oracle` (src/jvmOracle) associated with the tests, so it reads the replay corpus, the
// goldens and the JSON code as they do, and its task jvmOracleTest, part of `check` under -Prevokt.native only:
// `./gradlew check` neither compiles nor loads it. JDK 22 API and bytecode, built and run on JDK 25, as
// revokt-engine-upki (DECISIONS B109). In no publication: a compilation other than main is never published, and
// verifyDependencyScopes fails a published module that reaches dev.revokt:revokt-oracle*.
if (providers.gradleProperty("revokt.native").isPresent) {
    val oracleJdkBuild = 25
    val oracleJdkRelease = 22
    val oracleLauncher = javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(oracleJdkBuild)) }
    val oracleCompilation =
        kotlin.jvm().compilations.create("oracle") {
            associateWith(kotlin.jvm().compilations.getByName("test"))
            compileTaskProvider.configure {
                compilerOptions {
                    jvmTarget.set(JvmTarget.fromTarget(oracleJdkRelease.toString()))
                    freeCompilerArgs.set(
                        freeCompilerArgs.get().filterNot { it.startsWith("-Xjdk-release=") } +
                            "-Xjdk-release=$oracleJdkRelease",
                    )
                }
                (this as KotlinJvmCompile).kotlinJavaToolchain.toolchain.use(oracleLauncher)
            }
        }
    kotlin.sourceSets.named("jvmOracle") { languageSettings.optIn("dev.revokt.RevoktTestingApi") }

    // The cdylib and the CLI, built by cargo from native/ with its pinned toolchain and Cargo.lock, at a path the
    // target directory and profile name here (as revokt-engine-upki builds its shim). Cargo decides what is up to date.
    val nativeDir = rootProject.layout.projectDirectory.dir("native")
    val cargoTargetDir = nativeDir.dir("target")
    val oracleLibrary = cargoTargetDir.file("debug/${System.mapLibraryName("revokt_oracle")}")
    val oracleCli = cargoTargetDir.file("debug/revokt-oracle")
    val buildRevoktOracle =
        tasks.register<Exec>("buildRevoktOracle") {
            description = "Builds native/revokt-oracle (cargo build --locked): the binding's cdylib and the CLI."
            workingDir = nativeDir.asFile
            commandLine(
                "cargo",
                "build",
                "--locked",
                "-p",
                "revokt-oracle",
                "--profile",
                "dev",
                "--target-dir",
                cargoTargetDir.asFile.absolutePath,
            )
            doNotTrackState("cargo tracks the native build")
        }
    val jvmOracleTest =
        tasks.register<Test>("jvmOracleTest") {
            description = "The revokt-oracle Panama binding's tests (#118), on JDK $oracleJdkBuild."
            group = "verification"
            testClassesDirs = oracleCompilation.output.classesDirs
            classpath = oracleCompilation.output.allOutputs + oracleCompilation.runtimeDependencyFiles
            useJUnitPlatform()
            javaLauncher.set(oracleLauncher)
            dependsOn(buildRevoktOracle)
            jvmArgumentProviders.add(OracleNative(oracleLibrary.asFile, oracleCli.asFile))
            // Spec §9.1 harness heap while fuzz.yml fuzzes this compilation's target (#100), as for jvmTest above.
            if (jazzerFuzz == "1" || jazzerFuzz == "true" || jazzerFuzz == "yes") maxHeapSize = "256m"
        }
    tasks.named("check") { dependsOn(jvmOracleTest) }
    // #100: the differential JSON target's seeds are JsonFuzzTest's committed inputs, copied rather than committed twice,
    // so jvmOracleTest replays them through both implementations and the nightly starts its corpus from them.
    val differentialSeeds =
        tasks.register<Sync>("jsonDifferentialSeeds") {
            description = "JsonFuzzTest's committed inputs as JsonDifferentialFuzzTest's seeds (#100)."
            from("src/jvmTest/resources/dev/revokt/engine/json/JsonFuzzTestInputs") {
                into("dev/revokt/engine/json/JsonDifferentialFuzzTestInputs")
            }
            into(layout.buildDirectory.dir("generated/jvmOracleSeeds"))
        }
    kotlin.sourceSets.named("jvmOracle") { resources.srcDir(differentialSeeds) }
}

class OracleNative(
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) val library: File,
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) val cli: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> =
        listOf("-Drevokt.oracleLibrary=${library.absolutePath}", "-Drevokt.oracleCli=${cli.absolutePath}")
}
