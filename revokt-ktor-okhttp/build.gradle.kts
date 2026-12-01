// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import java.time.Duration

// The Ktor OkHttp engine adapter (spec §3 module table, §5.4 in ktor.md): `HttpClientConfig<OkHttpConfig>.revokt(…)`,
// whose engine block wires the engine's OkHttpClient with revokt-okhttp's `OkHttpClient.Builder.revokt`.
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // Spec §3: revokt-ktor-core and the engine. revokt-jsse and ktor-client-core come api through revokt-ktor-core
    // (Revokt and HttpClientConfig cross the adapter's signature), and the engine is api in its own binding only
    // ("Dependency scopes"; OkHttpConfig crosses it too).
    api(project(":revokt-ktor-core"))
    api(libs.ktor.client.okhttp)
    // The OkHttp binding the engine block calls (ktor.md), so the engine's client holds its SSLContext and the self-lockout
    // checks recognise it as they do any `.revokt(...)` client; none of its types crosses the adapter's signature. Its
    // OkHttp 4.12 is excluded: the engine brings OkHttp 5 (okhttp-jvm in its POM), and a Maven consumer would otherwise
    // get both jars, whose classes are the same.
    implementation(project(":revokt-okhttp")) { exclude(group = "com.squareup.okhttp3", module = "okhttp") }

    testImplementation(libs.kotlin.test.junit5)
    // RevoktKtorOkHttpTest's HTTP/2 server, on the OkHttp 5 line the engine runs.
    testImplementation(libs.mockwebserver5)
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
