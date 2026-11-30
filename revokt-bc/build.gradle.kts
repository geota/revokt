// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The BouncyCastle verifier (spec §3 module table, optional): JcaSignatureVerifier's OID tables, probe and
// classification over a private bcprov provider, for ML-DSA, SLH-DSA, the composite OIDs and the brainpool curves
// (#394; DECISIONS.md B38, release gating decided later).
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // Spec §3 "Dependency scopes": SignatureVerifier crosses the signature, and bcprov is api in revokt-bc only
    // (verifyDependencyScopes asserts the second).
    api(project(":revokt-engine"))
    api(libs.bcprov)

    testImplementation(libs.kotlin.test.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.withType<Test>().configureEach {
    systemProperty("junit.jupiter.execution.timeout.default", "60 s")
}
