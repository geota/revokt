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

    // Robolectric's JUnit 4 runner for the pure path-building and detection tests (CONTRIBUTING §6); it brings JUnit 4.
    testImplementation(libs.robolectric)
    // PlainDelegateChainTest's differential row runs OkHttp 4.12's own BasicCertificateChainCleaner (spec android.md).
    testImplementation(libs.okhttp)
    // The §9.1 chain generator, whose worlds the differential row signs with real keys.
    testImplementation(project(":revokt-testing"))
}
