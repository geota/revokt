// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import java.time.Duration

// The Ktor Java engine adapter (spec §3 module table, §5.4 in ktor.md): `HttpClientConfig<JavaHttpConfig>.revokt(…)`,
// which sets the engine's `java.net.http` client's SSLContext to `revokt.sslContext(delegate)`.
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // Spec §3: revokt-ktor-core and the engine. revokt-jsse and ktor-client-core come api through revokt-ktor-core
    // (Revokt and HttpClientConfig cross the adapter's signature), and the engine is api in its own binding only
    // ("Dependency scopes"; JavaHttpConfig crosses it too).
    api(project(":revokt-ktor-core"))
    api(libs.ktor.client.java)

    testImplementation(libs.kotlin.test.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// The Java engine runs on java.net.http, which Android does not have: an app on Android uses the OkHttp or Android
// engine (spec §5.4), so the API-28 signature check skips the engine's own types and checks everything else here.
animalsniffer {
    ignore("java.net.http.*")
}

// Every test here talks to a loopback server: none may hang the build. JUnit interrupts a test past the default
// timeout, and Gradle fails a test task that runs past its own.
tasks.withType<Test>().configureEach {
    systemProperty("junit.jupiter.execution.timeout.default", "60 s")
    timeout.set(Duration.ofMinutes(10))
}
