// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The Android binding (spec §3 module table, §5.2 and docs/spec/android.md): AndroidPlatformTrust (#379); storage, the
// fetcher, the logger and the lifecycle observer follow (#380 and later).
plugins {
    id("revokt.android-library")
}

android {
    namespace = "dev.revokt.android"
}

dependencies {
    // Spec §3 "Dependency scopes": revokt-jsse is api in every binding (its types cross the builder signatures).
    api(project(":revokt-jsse"))

    // Robolectric's JUnit 4 runner for the pure path-building and detection tests (CONTRIBUTING §6), and JUnit 4
    // itself, which Robolectric 4.18 does not bring.
    testImplementation(libs.robolectric)
    testImplementation(libs.junit4)
    // PlainDelegateChainTest's differential row runs OkHttp 4.12's own BasicCertificateChainCleaner (spec android.md).
    testImplementation(libs.okhttp)
    // The §9.1 chain generator, whose worlds the differential row signs with real keys.
    testImplementation(project(":revokt-testing"))

    constraints {
        // Robolectric 4.18 resolves bcprov-jdk18on 1.86 onto the unit-test classpaths; the catalog's 1.87 is the
        // version with the B47 advisories fixed.
        testImplementation(
            libs.bcprov,
        ) { because("GHSA-9pwp-9qqc-pr26, GHSA-qp49-qgx5-5m26; Robolectric 4.18 declares 1.86") }
    }
}
