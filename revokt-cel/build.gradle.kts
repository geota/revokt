// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The distrust-condition compiler (spec §3 module table, optional; §4.1): CEL in, a DistrustCondition out. It runs where
// a condition is written, in an app's unit test or on a JVM; the engine applies the result with no CEL dependency.
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // Spec §3 "Dependency scopes": DistrustCondition crosses the signature; no CEL type does, so dev.cel stays
    // implementation, in revokt-cel only (verifyDependencyScopes asserts both).
    api(project(":revokt-engine"))
    implementation(libs.cel)

    testImplementation(libs.kotlin.test.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.withType<Test>().configureEach {
    systemProperty("junit.jupiter.execution.timeout.default", "60 s")
    // GuideConditionsTest compiles the guide's examples; the path reaches it without entering the cache key.
    jvmArgumentProviders.add(GuideFile(rootProject.file("docs/guide/distrusting-keys.md")))
}

class GuideFile(
    @get:InputFile @get:PathSensitive(PathSensitivity.RELATIVE) val guide: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.guide=${guide.absolutePath}")
}
