// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import org.gradle.api.artifacts.component.ModuleComponentIdentifier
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
    // RevoktKtorOkHttpTest's HTTP/2 server. Its own OkHttp is newer than the engine's; the tests run on the engine's
    // (testRuntimeClasspath below).
    testImplementation(libs.mockwebserver5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// The tests run on the OkHttp the engine brings (#376): every module both classpaths share, OkHttp included, resolves
// at the published runtime classpath's version, not at mockwebserver's. OkHttpVersionTest asserts it.
configurations.testRuntimeClasspath { shouldResolveConsistentlyWith(configurations.runtimeClasspath.get()) }
configurations.testCompileClasspath { shouldResolveConsistentlyWith(configurations.compileClasspath.get()) }

/** The `okhttp-jvm` version the published runtime classpath resolves, read at execution. */
val engineOkHttpVersion: Provider<String> =
    configurations.runtimeClasspath
        .get()
        .incoming.artifacts.resolvedArtifacts
        .map { artifacts ->
            val versions =
                artifacts
                    .mapNotNull { it.id.componentIdentifier as? ModuleComponentIdentifier }
                    .filter { it.group == "com.squareup.okhttp3" && it.module == "okhttp-jvm" }
                    .map { it.version }
                    .toSet()
            versions.singleOrNull() ?: error("runtimeClasspath resolves okhttp-jvm $versions, expected one version")
        }

/** Passes the engine's OkHttp version, the runtime classpath's, to OkHttpVersionTest. */
class EngineOkHttpVersion(
    @get:Input val version: Provider<String>,
) : CommandLineArgumentProvider {
    override fun asArguments(): Iterable<String> = listOf("-Drevokt.engineOkhttpVersion=${version.get()}")
}

tasks.test { jvmArgumentProviders.add(EngineOkHttpVersion(engineOkHttpVersion)) }

// The published POM and Gradle module metadata (#376): revokt-okhttp's OkHttp 4.12 (`okhttp`) is excluded, so a consumer
// gets only the engine's OkHttp 5 (`okhttp-jvm` in its POM, `okhttp` 5 in its module metadata), never both jars.
val verifyPublishedOkHttp =
    tasks.register("verifyPublishedOkHttp") {
        description = "revokt-ktor-okhttp's POM and module metadata exclude revokt-okhttp's OkHttp 4.12."
        group = "verification"
        val pom = layout.buildDirectory.file("publications/maven/pom-default.xml")
        val module = layout.buildDirectory.file("publications/maven/module.json")
        inputs.file(pom)
        inputs.file(module)
        dependsOn("generatePomFileForMavenPublication", "generateMetadataFileForMavenPublication")
        // What is wrong with the published POM and module metadata for OkHttp, or nothing.
        val problemsOf: (String, String) -> List<String> = { pomXml, moduleJson ->
            val out = ArrayList<String>()
            val okhttp = "com.squareup.okhttp3:okhttp"
            val block = RegexOption.DOT_MATCHES_ALL
            // Each dependency's own coordinates, its exclusions stripped first, paired with its whole text.
            val deps =
                Regex("<dependency>(.*?)</dependency>", block)
                    .findAll(pomXml)
                    .map { match ->
                        val text = match.groupValues[1]
                        val own = text.replace(Regex("<exclusions>.*?</exclusions>", block), "")
                        val group = Regex("<groupId>([^<]*)</groupId>").find(own)?.groupValues?.get(1)
                        val artifact = Regex("<artifactId>([^<]*)</artifactId>").find(own)?.groupValues?.get(1)
                        "$group:$artifact" to text
                    }.toList()
            val excludesOkHttp =
                Regex("<exclusion>\\s*<groupId>com\\.squareup\\.okhttp3</groupId>\\s*<artifactId>okhttp</artifactId>")
            if (deps.any { it.first == okhttp }) out += "the POM declares $okhttp"
            val binding = deps.singleOrNull { it.first == "dev.revokt:revokt-okhttp" }?.second
            if (binding == null || !excludesOkHttp.containsMatchIn(binding)) {
                out += "the POM's revokt-okhttp dependency does not exclude $okhttp"
            }
            if (deps.none { it.first == "io.ktor:ktor-client-okhttp-jvm" }) {
                out +=
                    "the POM has no ktor-client-okhttp-jvm"
            }

            @Suppress("UNCHECKED_CAST")
            val metadata = groovy.json.JsonSlurper().parseText(moduleJson) as Map<String, Any?>
            @Suppress("UNCHECKED_CAST")
            for (variant in metadata["variants"] as List<Map<String, Any?>>) {
                @Suppress("UNCHECKED_CAST")
                for (d in variant["dependencies"] as List<Map<String, Any?>>? ?: emptyList()) {
                    val id = "${d["group"]}:${d["module"]}"
                    if (id == okhttp || id == "$okhttp-jvm") out += "${variant["name"]} declares $id"
                    @Suppress("UNCHECKED_CAST")
                    val excludes = d["excludes"] as List<Map<String, Any?>>? ?: emptyList()
                    val excluded = excludes.any { "${it["group"]}:${it["module"]}" == okhttp }
                    if (id == "dev.revokt:revokt-okhttp" && !excluded) {
                        out += "${variant["name"]}'s revokt-okhttp dependency does not exclude $okhttp"
                    }
                }
            }
            out
        }
        doLast {
            val problems = problemsOf(pom.get().asFile.readText(), module.get().asFile.readText())
            if (problems.isNotEmpty()) {
                throw GradleException(
                    "verifyPublishedOkHttp:\n" + problems.joinToString("\n") { "  - $it" } +
                        "\nKeep `implementation(project(\":revokt-okhttp\")) { exclude(group = " +
                        "\"com.squareup.okhttp3\", module = \"okhttp\") }` and declare no OkHttp directly (ktor.md, B63).",
                )
            }
        }
    }

tasks.named("check") { dependsOn(verifyPublishedOkHttp) }

// Every test here talks to a loopback server: none may hang the build. JUnit interrupts a test past the default
// timeout, and Gradle fails a test task that runs past its own.
tasks.withType<Test>().configureEach {
    systemProperty("junit.jupiter.execution.timeout.default", "60 s")
    timeout.set(Duration.ofMinutes(10))
}
