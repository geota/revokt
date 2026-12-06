// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

// The CI-only upki engine (spec §3 module table, test-plan.md §9.3; #132): a RevocationEngine over native/revokt-upki-shim
// through Panama. Included in settings only under -Prevokt.native. Never published: no maven-publish, not in the BOM, and
// verifyDependencyScopes fails any published module that reaches it. JDK 22 API and bytecode (-Xjdk-release=22, the
// spec's "jvm 22+"), built and tested on JDK 25, the matrix's LTS (DECISIONS B109).
plugins {
    id("org.jetbrains.kotlin.jvm")
    id("org.jlleitschuh.gradle.ktlint")
    id("io.gitlab.arturbosch.detekt")
}

// CONTRIBUTING §3 "Dependencies": every configuration locked, strictly, as the convention plugins lock theirs.
dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
}

val jdkBuild = 25
val jdkRelease = 22

kotlin {
    jvmToolchain(jdkBuild)
    compilerOptions {
        jvmTarget.set(JvmTarget.fromTarget(jdkRelease.toString()))
        freeCompilerArgs.add("-Xjdk-release=$jdkRelease")
        allWarningsAsErrors.set(true)
    }
}
tasks.withType<JavaCompile>().configureEach { options.release.set(jdkRelease) }

dependencies {
    implementation(project(":revokt-engine"))
    // C2spIndex's IndexFile keys its logs by ByteString (coverageEndMillis reads it); revokt-engine keeps Okio off its api.
    implementation(libs.okio)

    testImplementation(libs.kotlin.test.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    // EngineProbes judges the REVOKED probe with revokt-clubcard's reference evaluator.
    testImplementation(project(":revokt-clubcard"))
    testRuntimeOnly(libs.junit.platform.launcher)
    "detektPlugins"("dev.revokt.build:revokt-detekt-rules")
    // As the convention plugins pin them (GHSA-jhq6-gfmj-v8fx, GHSA-p47f-322f-whfh, GHSA-qqpg-mvqg-649v).
    constraints {
        add("ktlint", "ch.qos.logback:logback-core:1.5.34")
        add("ktlint", "ch.qos.logback:logback-classic:1.5.34")
    }
}

// The engine reads revokt's own index reader (C2spIndex) and the engine limits: friends of revokt-engine's jvm classes
// as they sit on each compile classpath, as data/seed's job is (DataArtifactPlugin).
fun engineOn(classpath: String) =
    configurations.named(classpath).map { c ->
        c.incoming
            .artifactView {
                componentFilter { it is ProjectComponentIdentifier && it.projectPath == ":revokt-engine" }
            }.files
    }
tasks.named<KotlinCompile>("compileKotlin") { friendPaths.from(engineOn("compileClasspath")) }
tasks.named<KotlinCompile>("compileTestKotlin") { friendPaths.from(engineOn("testCompileClasspath")) }

// #130's engine probes, run here on this engine (test-plan.md §9.3): revokt-engine's EngineProbes and the ClubcardCorpus
// it builds generations with, compiled into this module's tests from their one copy in revokt-engine's jvmTest.
val engineProbes =
    tasks.register<Sync>("syncEngineProbes") {
        description = "Copies revokt-engine's EngineProbes and ClubcardCorpus into this module's test sources."
        from(rootProject.file("revokt-engine/src/jvmTest/kotlin/dev/revokt")) {
            include("EngineProbes.kt", "ClubcardCorpus.kt")
        }
        into(layout.buildDirectory.dir("generated/engineProbes/kotlin/dev/revokt"))
    }
kotlin.sourceSets.named("test") {
    kotlin.srcDir(engineProbes.map { layout.buildDirectory.dir("generated/engineProbes/kotlin").get() })
}

// The shim, built by cargo from native/ with its pinned toolchain and Cargo.lock. Cargo decides what is up to date. The
// target directory and profile are named here, so CARGO_TARGET_DIR or a cargo config's build.target-dir cannot move
// the library away from the path the tests load: cargo's dev profile writes to <target-dir>/debug.
val nativeDir = rootProject.layout.projectDirectory.dir("native")
val cargoTargetDir = nativeDir.dir("target")
val cargoProfile = "dev"
val cargoProfileDir = "debug"
val shimLibrary = cargoTargetDir.file("$cargoProfileDir/${System.mapLibraryName("revokt_upki_shim")}")
val buildUpkiShim =
    tasks.register<Exec>("buildUpkiShim") {
        description = "Builds native/revokt-upki-shim (cargo build --locked), the one native artifact the engine loads."
        workingDir = nativeDir.asFile
        commandLine(
            "cargo",
            "build",
            "--locked",
            "-p",
            "revokt-upki-shim",
            "--profile",
            cargoProfile,
            "--target-dir",
            cargoTargetDir.asFile.absolutePath,
        )
        doNotTrackState("cargo tracks the native build")
    }

// revokt-oracle (native/revokt-oracle), the cross-engine suite's transcoder and clubcard-crlite oracle (#142), built the
// same way into the same target directory.
val oracleBinary = cargoTargetDir.file("$cargoProfileDir/revokt-oracle")
val buildRevoktOracle =
    tasks.register<Exec>("buildRevoktOracle") {
        description =
            "Builds native/revokt-oracle (cargo build --locked), the cross-engine suite's clubcard-crlite oracle."
        workingDir = nativeDir.asFile
        commandLine(
            "cargo",
            "build",
            "--locked",
            "-p",
            "revokt-oracle",
            "--profile",
            cargoProfile,
            "--target-dir",
            cargoTargetDir.asFile.absolutePath,
        )
        doNotTrackState("cargo tracks the native build")
        mustRunAfter(buildUpkiShim)
    }

ktlint {
    version.set(libs.versions.ktlint.asProvider())
    android.set(false)
    filter { exclude { it.file.path.contains("generated/engineProbes") } }
}
detekt {
    buildUponDefaultConfig = true
    config.setFrom(rootProject.layout.projectDirectory.file("detekt.yml"))
    source.setFrom("src/main/kotlin", "src/test/kotlin")
}
// Detekt 1.23 reads JVM targets up to 22: the bytecode target, not the toolchain's.
tasks.withType<io.gitlab.arturbosch.detekt.Detekt>().configureEach { jvmTarget = jdkRelease.toString() }
tasks.withType<io.gitlab.arturbosch.detekt.DetektCreateBaselineTask>().configureEach {
    jvmTarget = jdkRelease.toString()
}
tasks.named("check") {
    dependsOn(
        tasks.withType<io.gitlab.arturbosch.detekt.Detekt>().matching {
            !it.name.startsWith("detektBaseline") && it.name != "detektGenerateConfig"
        },
    )
}

// The large corpus (docs/dev/corpus.md): `-Prevokt.corpus=<checkout>` adds the CT seed's leaves to the cross-engine suite.
val corpus: File? = providers.gradleProperty("revokt.corpus").orNull?.let { rootProject.file(it) }

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    dependsOn(buildUpkiShim, buildRevoktOracle)
    // Panama's restricted methods (libraryLookup, downcallHandle) warn on JDK 22+ without it.
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    jvmArgumentProviders.add(
        UpkiTestInputs(shimLibrary.asFile, oracleBinary.asFile, rootProject.file("corpus/clubcard")),
    )
    corpus?.let {
        // Only the trees the suite reads are inputs; the path reaches the tests without entering the cache key.
        jvmArgumentProviders.add(CorpusDir(it, fileTree(it) { include("ct-seed/**", "issuer/**") }))
        maxHeapSize = "2g"
    }
}

class UpkiTestInputs(
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) val shim: File,
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) val oracle: File,
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val corpus: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> =
        listOf(
            "-Drevokt.upkiShim=${shim.absolutePath}",
            "-Drevokt.oracle=${oracle.absolutePath}",
            "-Drevokt.clubcardCorpus=${corpus.absolutePath}",
        )
}

class CorpusDir(
    @get:Internal val dir: File,
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE) val files: FileTree,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.corpus=${dir.absolutePath}")
}
