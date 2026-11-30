// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The test kit (spec §3 module table, §11 0.3): SymVerifier, the reference walker and the §9.1 chain generator,
// moved from revokt-engine's test source set (#391); the recorded fixtures follow, and FakeRevokt with the output-type
// test factories (#392). Built from revokt's public API only (spec §3), so it carries its own DER reader and writer.
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // SignatureVerifier and VerifyResult cross the kit's signatures (spec §3 "Dependency scopes").
    api(project(":revokt-engine"))

    testImplementation(libs.kotlin.test.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}
