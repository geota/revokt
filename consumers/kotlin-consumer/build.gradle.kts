// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
plugins {
    alias(libs.plugins.kotlin.jvm)
    application
}

val revoktVersion: String = providers.gradleProperty("revokt.version").getOrElse("0.4.0-SNAPSHOT")

kotlin {
    jvmToolchain(21)
    // A use of an opt-in API without the opt-in is a warning; here it fails the build, so the compile proves which
    // surface needs none (#391).
    compilerOptions { allWarningsAsErrors.set(true) }
}

dependencies {
    implementation(platform("dev.revokt:revokt-bom:$revoktVersion"))
    implementation("dev.revokt:revokt-engine")
    implementation("dev.revokt:revokt-jsse")
    implementation("dev.revokt:revokt-testing")
    implementation("dev.revokt:revokt-cel")
    // The README quickstarts (#395, src/main/kotlin/dev/revokt/consumer/quickstart): compiled, never run.
    implementation("dev.revokt:revokt-okhttp")
    implementation("dev.revokt:revokt-ktor-okhttp")
}

application {
    mainClass.set("dev.revokt.consumer.KotlinConsumerKt")
}
