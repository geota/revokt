// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The test kit (spec §3 module table, §11 0.3): SymVerifier, the reference walker, the §9.1 chain generator and the
// recorded fixtures (#391); FakeRevokt and the output-type test factories (#392, spec testing.md). Built from revokt's
// public API, plus the §3.2 seam, one runtime hook and the output types' builders, all @RevoktInternalApi (testing.md),
// so it carries its own DER reader and writer.
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // SignatureVerifier and VerifyResult cross the kit's signatures (spec §3 "Dependency scopes").
    api(project(":revokt-engine"))
    // FakeRevokt.builder() returns a Revokt.Builder, and setRevoked takes a Revokt (spec §3, testing.md).
    api(project(":revokt-jsse"))

    testImplementation(libs.kotlin.test.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}
