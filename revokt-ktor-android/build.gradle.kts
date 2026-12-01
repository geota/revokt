// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import java.time.Duration

// The Ktor Android engine adapter (spec §3 module table, §5.4 in ktor.md):
// `HttpClientConfig<AndroidEngineConfig>.revokt(…)`, whose `sslManager` gives each HttpsURLConnection a socket factory
// of `revokt.sslContext(delegate)`. Ktor's Android engine is a JVM artifact over HttpURLConnection (spec §3), so this
// is a JVM module and its tests run on the JVM.
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // Spec §3: revokt-ktor-core and the engine. revokt-jsse and ktor-client-core come api through revokt-ktor-core
    // (Revokt and HttpClientConfig cross the adapter's signature), and the engine is api in its own binding only
    // ("Dependency scopes"; AndroidEngineConfig crosses it too).
    api(project(":revokt-ktor-core"))
    api(libs.ktor.client.android)

    testImplementation(libs.kotlin.test.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// Every test here talks to a loopback server: none may hang the build. JUnit interrupts a test past the default
// timeout, and Gradle fails a test task that runs past its own.
tasks.withType<Test>().configureEach {
    systemProperty("junit.jupiter.execution.timeout.default", "60 s")
    timeout.set(Duration.ofMinutes(10))
}
