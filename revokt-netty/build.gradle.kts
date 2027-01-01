// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import java.time.Duration

// The Netty binding (spec §3 module table, §4): `Revokt.nettySslContext(…)`, a client `SslContext` over
// `revokt.sslContext(delegate, keyManagers)`, which gRPC over Netty takes too.
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // Spec §3: revokt-jsse and Netty, both api ("Dependency scopes": revokt-jsse in every binding, the client in its own
    // binding only; Revokt and SslContext cross the function's signature).
    api(project(":revokt-jsse"))
    api(libs.netty.handler)

    testImplementation(libs.kotlin.test.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    // The TLS provider that resumes a session made without a host check for an engine that asks for one.
    testImplementation(libs.conscrypt.openjdk.uber)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// The Netty 4.2 leg: the test classes, compiled against 4.1, run on a runtime classpath that resolves the catalog's
// `netty42` in place of `netty`, as revokt-okhttp's testOkHttp5 does.
val netty42Runtime =
    configurations.register("netty42TestRuntimeClasspath") {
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
    add("netty42TestRuntimeClasspath", libs.netty42.handler)
}

val testNetty42 =
    tasks.register<Test>("testNetty42") {
        description = "revokt-netty's tests on the newest Netty 4.2."
        group = "verification"
        val test = sourceSets.test.get()
        testClassesDirs = test.output.classesDirs
        classpath = test.output + sourceSets.main.get().output + files(netty42Runtime)
        // NettyVersionTest reads it: the leg fails if Netty 4.2 did not replace 4.1 on this classpath.
        systemProperty("revokt.nettyVersion", libs.versions.netty42.get())
        mustRunAfter(tasks.test)
    }

tasks.test { systemProperty("revokt.nettyVersion", libs.versions.netty.get()) }

// gRPC over Netty: a source set of its own, since grpc-netty brings Netty 4.2, which would replace 4.1 in `test`.
val grpcTest =
    sourceSets.create("grpcTest") {
        compileClasspath += sourceSets.main.get().output + sourceSets.test.get().output
        runtimeClasspath += sourceSets.main.get().output + sourceSets.test.get().output
    }
configurations.named(grpcTest.implementationConfigurationName) { extendsFrom(configurations.testImplementation.get()) }
configurations.named(grpcTest.runtimeOnlyConfigurationName) { extendsFrom(configurations.testRuntimeOnly.get()) }
dependencies {
    add(grpcTest.implementationConfigurationName, platform(libs.netty42.bom))
    add(grpcTest.implementationConfigurationName, libs.grpc.netty)
    add(grpcTest.implementationConfigurationName, libs.grpc.stub)
}
// Annotations that no test reads, each signed by a key the build does not trust: left out, so there is nothing to verify.
for (classpath in listOf(grpcTest.compileClasspathConfigurationName, grpcTest.runtimeClasspathConfigurationName)) {
    configurations.named(classpath) {
        exclude(group = "com.google.android", module = "annotations")
        exclude(group = "org.codehaus.mojo", module = "animal-sniffer-annotations")
    }
}
// The test PKI and server are `internal` in `test`.
kotlin.target.compilations.named("grpcTest") { associateWith(kotlin.target.compilations.getByName("test")) }

val testGrpc =
    tasks.register<Test>("testGrpc") {
        description = "gRPC over Netty through revokt-netty's context."
        group = "verification"
        testClassesDirs = grpcTest.output.classesDirs
        classpath = grpcTest.runtimeClasspath
        mustRunAfter(testNetty42)
    }

tasks.named("check") { dependsOn(testNetty42, testGrpc) }

// Every test here talks to a loopback server: none may hang a leg. JUnit interrupts a test past the default timeout,
// and Gradle fails a test task that runs past its own.
tasks.withType<Test>().configureEach {
    // Conscrypt loads its JNI library; JDK 24+ warn and a later release blocks it without this, as in revokt-jsse.
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty("junit.jupiter.execution.timeout.default", "60 s")
    timeout.set(Duration.ofMinutes(10))
}
