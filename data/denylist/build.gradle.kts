// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The denylist job (onecrl.md §3, #525): builds the revokt-denylist data artifact through the data-artifact convention
// plugin. Nothing compiled here ships; .github/workflows/release-seed.yml runs it weekly and releases the jar.
plugins {
    id("revokt.data-artifact")
}

dependencies {
    // The job checks its file with the engine's own loader (friendPaths, the plugin).
    implementation(project(":revokt-engine"))
    // The loader's entries are Okio ByteStrings, which the job compares with its own.
    implementation(libs.okio)

    testImplementation(libs.kotlin.test.junit5)
    // The parsers' Jazzer targets (CONTRIBUTING §6): JUnit replays their inputs in check. Nightly fuzzing of a plain-JVM
    // module's targets is #573.
    testImplementation(libs.jazzer.junit)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}
