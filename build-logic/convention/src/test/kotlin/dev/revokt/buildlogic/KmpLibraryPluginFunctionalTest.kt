// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * TestKit (CONTRIBUTING §3): the kmp-library convention registers the gates and wires them to `check`, and
 * `verifyDependencyScopes` keeps JMH out of every published variant (#146).
 */
class KmpLibraryPluginFunctionalTest {
    private fun project(body: String = ""): File {
        val dir = Files.createTempDirectory("revokt-kmp").toFile()
        File(dir, "settings.gradle.kts").writeText(
            """
            dependencyResolutionManagement { repositories { mavenCentral() } }
            rootProject.name = "probe"
            """.trimIndent(),
        )
        File(dir, "detekt.yml").writeText("build:\n  maxIssues: 0\n")
        File(dir, "detekt-common.yml").writeText("build:\n  maxIssues: 0\n")
        File(dir, "build.gradle.kts").writeText("plugins { id(\"revokt.kmp-library\") }\n$body")
        File(dir, "gradle.properties").writeText("org.gradle.java.installations.auto-download=false\n")
        File(dir, "src/commonMain/kotlin").mkdirs()
        return dir
    }

    @Test
    fun `kmp-library registers detektCommonMain, the POM and scope assertions and wires them to check`() {
        val dir = project()
        val result = GradleRunner.create()
            .withProjectDir(dir)
            .withPluginClasspath()
            .withArguments("tasks", "--all", "--offline", "-q")
            .build()
        val out = result.output
        for (task in listOf("detektCommonMain", "verifyPomLicenses", "verifyDependencyScopes", "ktlintCheck")) {   // apiCheck is the root plugin's
            assertTrue(out.contains(task), "missing task $task in:\n$out")
        }
        val dependencies = GradleRunner.create()
            .withProjectDir(dir)
            .withPluginClasspath()
            .withArguments("help", "--task", "check", "--offline", "-q")
            .build()
        assertTrue(dependencies.output.contains("check"), "check is not a task:\n${dependencies.output}")
    }

    private fun scopes(dir: File): GradleRunner =
        GradleRunner.create()
            .withProjectDir(dir)
            .withPluginClasspath()
            // Generating the POMs and module files resolves the probe's classpaths, which an offline probe cannot lock: the
            // declared dependencies and constraints are checked here, and the scan of the generated files in
            // VerifyDependencyScopesTaskTest and by every module's check.
            .withArguments(
                listOf("verifyDependencyScopes", "--offline", "--stacktrace") +
                    listOf("Jvm", "KotlinMultiplatform").flatMap { p ->
                        listOf("-x", "generatePomFileFor${p}Publication", "-x", "generateMetadataFileFor${p}Publication")
                    },
            )

    @Test
    fun `verifyDependencyScopes passes JMH declared in an unpublished benchmark compilation`() {
        val dir = project(
            """
            kotlin { jvm { compilations.create("benchmark") { defaultSourceSet { dependencies { implementation("$JMH") } } } } }
            """.trimIndent(),
        )
        try {
            val result = scopes(dir).build()
            assertEquals(TaskOutcome.SUCCESS, result.task(":verifyDependencyScopes")?.outcome, result.output)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `verifyDependencyScopes fails JMH leaked into a published variant`() {
        for (sourceSet in listOf("commonMain", "jvmMain")) {
            val dir = project(
                """
                kotlin { sourceSets.getByName("$sourceSet").dependencies { implementation("$JMH") } }
                """.trimIndent(),
            )
            try {
                val result = scopes(dir).buildAndFail()
                assertEquals(TaskOutcome.FAILED, result.task(":verifyDependencyScopes")?.outcome, result.output)
                assertTrue(result.output.contains("belong only in the unpublished benchmark source set"), result.output)
            } finally {
                dir.deleteRecursively()
            }
        }
    }

    @Test
    fun `verifyDependencyScopes fails a JMH constraint on a published variant`() {
        // A constraint resolves nothing here but is published, in the POM's dependencyManagement and in module.json.
        val dir = project(
            """
            dependencies { constraints { add("jvmMainImplementation", "$JMH") } }
            """.trimIndent(),
        )
        try {
            val result = scopes(dir).buildAndFail()
            assertEquals(TaskOutcome.FAILED, result.task(":verifyDependencyScopes")?.outcome, result.output)
            assertTrue(result.output.contains("[org.openjdk.jmh:jmh-core]"), result.output)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `verifyDependencyScopes fails kotlinx-benchmark's runtime leaked into a published variant`() {
        val dir = project(
            """
            kotlin { sourceSets.getByName("jvmMain").dependencies { api("org.jetbrains.kotlinx:kotlinx-benchmark-runtime:0.5.0") } }
            """.trimIndent(),
        )
        try {
            val result = scopes(dir).buildAndFail()
            assertTrue(result.output.contains("org.jetbrains.kotlinx:kotlinx-benchmark-runtime"), result.output)
        } finally {
            dir.deleteRecursively()
        }
    }

    private companion object {
        const val JMH = "org.openjdk.jmh:jmh-core:1.37"
    }
}
