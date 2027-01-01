// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

pluginManagement {
    includeBuild("build-logic")
    repositories {
        gradlePluginPortal()
        mavenCentral()
        // Google's groups (androidx.*, com.android.*) come only from google(), so no lookup for them reaches Maven
        // Central or the plugin portal (#463). Not com.google.android.*: Central hosts some of its subgroups.
        exclusiveContent {
            forRepository { google() }
            filter {
                includeGroupByRegex("androidx\\..*")
                includeGroupByRegex("com\\.android(\\..*)?")
            }
        }
    }
}

plugins {
    // Reproducible wrapper + toolchain discipline live in gradle.properties; no settings plugins yet.
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        mavenCentral()
        exclusiveContent {
            forRepository { google() }
            filter {
                includeGroupByRegex("androidx\\..*")
                includeGroupByRegex("com\\.android(\\..*)?")
            }
        }
    }
}

// Library substitution for the detekt rule set that lives in build-logic (dev.revokt.build:revokt-detekt-rules).
includeBuild("build-logic")

rootProject.name = "revokt"

include(":revokt-bc")
include(":revokt-cel")
include(":revokt-clubcard")
include(":revokt-engine")
include(":revokt-jsse")
include(":revokt-okhttp")
include(":revokt-netty")
include(":revokt-ktor-core")
include(":revokt-ktor-java")
include(":revokt-ktor-okhttp")
include(":revokt-ktor-cio")
include(":revokt-ktor-android")
include(":revokt-testing")
include(":revokt-bom")

// The seed job (spec §6.5, §7.2, #145): builds the revokt-seed-<channel> jars (GitHub release assets in 0.2), never code.
include(":revokt-seed")
project(":revokt-seed").projectDir = file("data/seed")

// The denylist job (onecrl.md §3, #525): builds the revokt-denylist jar (a GitHub release asset), never code.
include(":revokt-denylist")
project(":revokt-denylist").projectDir = file("data/denylist")

// The Android modules (CONTRIBUTING §6, #378): only under -Prevokt.ci, so `./gradlew check` needs no Android SDK.
if (providers.gradleProperty("revokt.ci").isPresent) {
    include(":revokt-android")
    include(":revokt-android-work")
    // MinifiedConsumerTest's app (#389): a minified release build over the shipped consumer R8 rules, which the nightly
    // runs on one emulator image. Not published.
    include(":android-minified")
    project(":android-minified").projectDir = file("consumers/android-minified")
}

// CI-only: the upki-backed engine needs JDK 22 and the native shim (native/). Never part of `./gradlew check`.
if (providers.gradleProperty("revokt.native").isPresent) {
    include(":revokt-engine-upki")
}
