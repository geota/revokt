// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import java.time.Duration

// The Ktor fetcher (spec §3 module table, §5.4 in ktor.md): `KtorHttpFetcher` over a consumer's `HttpClient`, which
// refuses Ktor's CIO engine on Android (R CIO_ON_ANDROID). The per-engine adapters are revokt-ktor-okhttp, -java, -cio
// and -android (#376, #377), each on top of this module.
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // Spec §3 "Dependency scopes": revokt-jsse is api in every binding, and Ktor api in its own bindings only
    // (verifyDependencyScopes asserts the second). HttpClient crosses KtorHttpFetcher's constructor.
    api(project(":revokt-jsse"))
    api(libs.ktor.client.core)

    // Test only, never on a published classpath (#375): Ktor's MockEngine, and CIO as the real engine.
    testImplementation(libs.ktor.client.mock)
    testImplementation(libs.ktor.client.cio)
    // The OkHttp engine and revokt-okhttp's wiring, for the preconfigured client's self-lockout check (test only).
    testImplementation(libs.ktor.client.okhttp)
    testImplementation(project(":revokt-okhttp"))
    testImplementation(libs.kotlin.test.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// Ktor 3.6 runs HttpStatement.execute's block on the engine's dispatcher under this property (the default from Ktor
// 4): the fetcher must read the body on the fetch's thread either way (#375 review). The property is read once per JVM,
// so this leg is its own test task.
val testEngineDispatcher =
    tasks.register<Test>("testEngineDispatcher") {
        description = "KtorHttpFetcher's body read under io.ktor.client.statement.useEngineDispatcher=true."
        group = "verification"
        val test = sourceSets.test.get()
        testClassesDirs = test.output.classesDirs
        classpath = test.runtimeClasspath
        filter { includeTestsMatching("dev.revokt.ktor.fetch.EngineDispatcherTest") }
        systemProperty("io.ktor.client.statement.useEngineDispatcher", "true")
        systemProperty("revokt.engineDispatcherLeg", "true")
        mustRunAfter(tasks.test)
    }

tasks.named("check") { dependsOn(testEngineDispatcher) }

// Every test here talks to a loopback server or a mock engine: none may hang the build. JUnit interrupts a test past
// the default timeout, which the fetcher honours, and Gradle fails a test task that runs past its own.
tasks.withType<Test>().configureEach {
    systemProperty("junit.jupiter.execution.timeout.default", "60 s")
    timeout.set(Duration.ofMinutes(10))
}
