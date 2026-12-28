// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

buildscript {
    dependencies {
        constraints {
            // kotlin-dsl asks for Gradle's embedded Kotlin Gradle plugin; take the catalog's, which
            // build-logic/build.gradle.kts loads for both projects, whenever the embedded one is older (Gradle 9.7.0
            // embedded 2.4.0, GHSA-r937-wjx7-w2jp; #275).
            classpath(libs.kotlin.gradle.plugin)
        }
    }
}

plugins {
    `kotlin-dsl`
    kotlin("jvm")
}

group = "dev.revokt.build"

dependencyLocking {
    lockAllConfigurations()
}

kotlin {
    jvmToolchain(21)
}

dependencies {
    constraints {
        // detekt's HTML reporter pulls freemarker 2.3.32 (GHSA-27j2-h3m2-8237); every build-classpath consumer takes the fix.
        implementation("org.freemarker:freemarker:2.3.35") { because("GHSA-27j2-h3m2-8237; detekt 1.23.8 declares 2.3.32") }
        // AGP 9.5.3 pulls these onto the build classpath at versions with advisories (#378; DECISIONS.md B47, a lead
        // decision for the maintainer to confirm). AndroidLibraryPlugin raises the same ones on Android lint's own classpath.
        implementation("com.google.guava:guava:33.7.2-jre") { because("GHSA-xxph-c9ww-hj94; AGP 9.5.3 declares 33.4.0-jre") }
        implementation("org.apache.commons:commons-lang3:3.18.0") { because("GHSA-j288-q9x7-2f5v; AGP 9.5.3 resolves 3.16.0") }
        implementation("org.bitbucket.b_c:jose4j:0.9.6") { because("GHSA-3677-xxcr-wjqv; AGP 9.5.3 declares 0.9.5") }
        implementation("org.jdom:jdom2:2.0.6.1") { because("GHSA-2363-cqg2-863c; AGP 9.5.3 declares 2.0.6") }
        implementation("org.bouncycastle:bcprov-jdk18on:1.87") { because("GHSA-9pwp-9qqc-pr26, GHSA-qp49-qgx5-5m26; AGP 9.5.3 declares 1.80.2") }
        implementation("org.bouncycastle:bcpkix-jdk18on:1.87") { because("GHSA-wg6q-6289-32hp; AGP 9.5.3 declares 1.80.2") }
        implementation("org.bouncycastle:bcutil-jdk18on:1.87") { because("keeps bcutil aligned with bcprov and bcpkix") }
    }
    implementation(libs.kotlin.gradle.plugin)
    implementation(libs.detekt.gradle.plugin)
    implementation(libs.ktlint.gradle.plugin)
    implementation(libs.bcv.gradle.plugin)
    implementation(libs.kover.gradle.plugin)
    implementation(libs.animalsniffer.gradle.plugin)
    implementation(libs.android.gradle.plugin)
    // revokt-engine's per-handshake benchmarks (#146): applied there, to its unpublished jvmBenchmark compilation only.
    implementation(libs.kotlinx.benchmark.gradle.plugin)

    testImplementation(gradleTestKit())
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.kotlin.test)
    // StrictJsonFuzzTest (CONTRIBUTING §6): JUnit replays its inputs in check.
    testImplementation(libs.jazzer.junit)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    // Jazzer's scan of this large classpath fills Gradle's default 512 MB, and under load ran out before any input ran.
    maxHeapSize = "1g"
    // Tests that read the root project's files (SpecStatusTaskTest, RuleGrowabilityTest, KeyExpiryTest): declared, so a
    // change to one re-runs them instead of leaving the task up to date.
    inputs.files(
        rootDir.resolve("../docs/spec/revokt-spec.md"),
        rootDir.resolve("../docs/spec/test-plan.md"),
        rootDir.resolve("../revokt-engine/src/jvmTest/resources/dev/revokt/engine/policy/rule-growability.tsv"),
        rootDir.resolve("../gradle/verification-keyring.keys"),
        rootDir.resolve("../consumers/android-consumer/gradle/verification-metadata.xml"),
    ).withPathSensitivity(PathSensitivity.RELATIVE).withPropertyName("rootProjectFiles")
}

gradlePlugin {
    plugins {
        register("root") {
            id = "revokt.root"
            implementationClass = "dev.revokt.buildlogic.RootPlugin"
        }
        register("kmpLibrary") {
            id = "revokt.kmp-library"
            implementationClass = "dev.revokt.buildlogic.KmpLibraryPlugin"
        }
        register("jvmLibrary") {
            id = "revokt.jvm-library"
            implementationClass = "dev.revokt.buildlogic.JvmLibraryPlugin"
        }
        register("androidLibrary") {
            id = "revokt.android-library"
            implementationClass = "dev.revokt.buildlogic.AndroidLibraryPlugin"
        }
        register("bom") {
            id = "revokt.bom"
            implementationClass = "dev.revokt.buildlogic.BomPlugin"
        }
        register("dataArtifact") {
            id = "revokt.data-artifact"
            implementationClass = "dev.revokt.buildlogic.DataArtifactPlugin"
        }
    }
}
