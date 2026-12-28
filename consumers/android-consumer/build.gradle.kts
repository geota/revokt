// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import java.util.zip.ZipFile

// An Android app on the floor (spec §3, §11, Appendix A; test-plan.md `consumers/android-consumer`): the catalog's
// agp-floor, minSdk 28, lint NewApi fatal, checkAarMetadata on. `check` dexes every published artifact an Android app
// would use (verifyDex reads the debug APK), links them through R8 in the minified release build, runs lint, and runs the
// unit test that compiles a distrust condition with revokt-cel. Java sources, so no Kotlin Gradle plugin.
plugins {
    alias(libs.plugins.android.application.floor)
}

val revoktVersion: String = providers.gradleProperty("revokt.version").getOrElse("0.4.0-SNAPSHOT")

android {
    namespace = "dev.revokt.consumer.android"
    // OkHttp 5.5's okhttp-android AAR (through revokt-ktor-okhttp's Ktor engine) requires compileSdk 37, which the SDK
    // installs as platforms;android-37.0: the minor level is what an AGP before 8.10 cannot name (DECISIONS B89).
    compileSdk = 37
    compileSdkMinor = 0

    defaultConfig {
        applicationId = "dev.revokt.consumer.android"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "1"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    lint {
        abortOnError = true
        fatal += "NewApi"
        checkReleaseBuilds = false
    }
}

dependencies {
    implementation(platform("dev.revokt:revokt-bom:$revoktVersion"))
    implementation("dev.revokt:revokt-jsse")
    implementation("dev.revokt:revokt-android")
    implementation("dev.revokt:revokt-android-work")
    implementation("dev.revokt:revokt-okhttp")
    implementation("dev.revokt:revokt-ktor-core")
    implementation("dev.revokt:revokt-ktor-okhttp")
    implementation("dev.revokt:revokt-ktor-android")
    // The app reads a compiled DistrustCondition; only its unit test holds the CEL compiler (spec §4.1).
    testImplementation("dev.revokt:revokt-cel")
    testImplementation(libs.junit4)
}

// One class per artifact, as its dex type descriptor. A dex file stores every type descriptor in its string table, so
// each one appears verbatim in some classes*.dex of the debug APK, which D8 builds from every runtime jar unminified.
val expectedTypes =
    listOf(
        "dev/revokt/clubcard/", // revokt-clubcard, any class: it has no public entry point an app calls
        "dev/revokt/CrliteChannel", // revokt-engine
        "dev/revokt/jsse/Revokt", // revokt-jsse
        "dev/revokt/android/AndroidPlatformTrust", // revokt-android
        "dev/revokt/android/work/RevoktSyncWorker", // revokt-android-work
        "dev/revokt/okhttp/RevoktOkHttp", // revokt-okhttp
        "dev/revokt/ktor/KtorHttpFetcher", // revokt-ktor-core
        "dev/revokt/ktor/okhttp/RevoktKtorOkHttp", // revokt-ktor-okhttp
        "dev/revokt/ktor/android/RevoktKtorAndroid", // revokt-ktor-android
    ).map { "L$it" }

val verifyDex =
    tasks.register("verifyDex") {
        description = "Fails unless the debug APK's dex files hold a class of every published artifact, and none of CEL's."
        group = "verification"
        dependsOn("assembleDebug")
        val apkDir = layout.buildDirectory.dir("outputs/apk/debug")
        val expected = expectedTypes
        inputs.dir(apkDir)
        doLast {
            val apks = apkDir.get().asFile.listFiles { f -> f.name.endsWith(".apk") }.orEmpty()
            check(apks.size == 1) { "expected one debug APK in ${apkDir.get()}, found ${apks.map { it.name }}" }
            val dexBytes =
                ZipFile(apks.single()).use { zip ->
                    zip.entries().asSequence()
                        .filter { it.name.matches(Regex("classes\\d*\\.dex")) }
                        .map { e -> zip.getInputStream(e).use { it.readBytes() } }
                        .toList()
                }
            check(dexBytes.isNotEmpty()) { "the debug APK has no classes*.dex: the dex step did not run" }
            val texts = dexBytes.map { String(it, Charsets.ISO_8859_1) }
            val missing = expected.filter { type -> texts.none { it.contains(type) } }
            check(missing.isEmpty()) {
                "classes*.dex lack $missing: an artifact was not dexed. Check the dependency list in " +
                    "consumers/android-consumer/build.gradle.kts against the published modules (spec §3)."
            }
            val cel = listOf("Ldev/cel/", "Ldev/revokt/cel/").filter { type -> texts.any { it.contains(type) } }
            check(cel.isEmpty()) { "classes*.dex hold $cel: the CEL compiler belongs in the unit test only (spec §4.1)" }
            logger.lifecycle("android-consumer: ${dexBytes.size} dex file(s) hold every artifact (${expected.size})")
        }
    }

tasks.named("check") { dependsOn(verifyDex, "assembleRelease") }
