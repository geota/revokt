// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import java.time.Duration

// The OkHttp binding (spec §3 module table): `OkHttpFetcher` now, the client wiring with #374. Compiled against OkHttp
// 4.12 (spec §3) and tested on it by `test`, and on the newest OkHttp 5.x by `testOkHttp5` (D9, B39).
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // Spec §3 "Dependency scopes": revokt-jsse is api in every binding, and OkHttp api in its own binding only
    // (verifyDependencyScopes asserts the second).
    api(project(":revokt-jsse"))
    api(libs.okhttp)
    // Body.kt reads okio types itself; the catalog's okio, as everywhere, rather than the older one OkHttp 4.12 names.
    implementation(libs.okio)

    testImplementation(libs.kotlin.test.junit5)
    testImplementation(libs.mockwebserver)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// The OkHttp 5 leg (D9): the test classes, compiled against 4.12, run on a runtime classpath that resolves the
// catalog's `okhttp5` in place of `okhttp`. One resolution of the same declared dependencies, so OkHttp 5's own
// dependencies (okio, the Kotlin stdlib) are resolved together with the rest rather than added beside them.
val okhttp5Runtime =
    configurations.register("okhttp5TestRuntimeClasspath") {
        isCanBeConsumed = false
        isCanBeResolved = true
        extendsFrom(configurations.testImplementation.get(), configurations.testRuntimeOnly.get())
        val source = configurations.testRuntimeClasspath.get().attributes
        attributes {
            for (key in source.keySet()) {
                @Suppress("UNCHECKED_CAST")
                attribute(key as Attribute<Any>, checkNotNull(source.getAttribute(key)))
            }
        }
    }
dependencies {
    add("okhttp5TestRuntimeClasspath", libs.okhttp5)
    add("okhttp5TestRuntimeClasspath", libs.mockwebserver5)
}

val testOkHttp5 =
    tasks.register<Test>("testOkHttp5") {
        description = "revokt-okhttp's tests on the newest OkHttp 5.x (D9)."
        group = "verification"
        val test = sourceSets.test.get()
        testClassesDirs = test.output.classesDirs
        classpath = test.output + sourceSets.main.get().output + files(okhttp5Runtime)
        // OkHttpVersionTest reads it: the leg fails if OkHttp 5 did not replace 4.12 on this classpath.
        systemProperty("revokt.okhttpVersion", libs.versions.okhttp5.get())
        mustRunAfter(tasks.test)
    }

tasks.test { systemProperty("revokt.okhttpVersion", libs.versions.okhttp.get()) }

tasks.named("check") { dependsOn(testOkHttp5) }

// Every test here talks to a loopback server: none may hang a leg. JUnit interrupts a test past the default timeout,
// which the fetcher honours, and Gradle fails a test task that runs past its own.
tasks.withType<Test>().configureEach {
    systemProperty("junit.jupiter.execution.timeout.default", "60 s")
    timeout.set(Duration.ofMinutes(10))
}
