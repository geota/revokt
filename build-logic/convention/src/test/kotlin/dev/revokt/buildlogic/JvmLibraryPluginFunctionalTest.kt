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
 * TestKit (CONTRIBUTING §3): the jvm-library convention wires its gates to `check`, and `verifyDependencyScopes` holds
 * spec §3 "Dependency scopes": revokt-engine is `api` in revokt-jsse, and no published module reaches an oracle
 * (CONTRIBUTING §3 "Oracles are tools, never shipped").
 */
class JvmLibraryPluginFunctionalTest {
    /**
     * A build of a stand-in `revokt-engine`, a stand-in `revokt-oracle` and a `revokt-jsse` on the jvm-library plugin, which
     * declares revokt-engine in [engineScope] and any [extra] dependencies.
     */
    private fun project(
        engineScope: String,
        extra: String = "",
    ): File {
        val dir = Files.createTempDirectory("revokt-jvm").toFile()
        File(dir, "settings.gradle.kts").writeText(
            """
            dependencyResolutionManagement { repositories { mavenCentral() } }
            rootProject.name = "probe"
            include(":revokt-engine", ":revokt-oracle", ":revokt-jsse")
            """.trimIndent(),
        )
        File(dir, "detekt.yml").writeText("build:\n  maxIssues: 0\n")
        File(dir, "gradle.properties").writeText("org.gradle.java.installations.auto-download=false\n")
        File(dir, "revokt-engine").mkdirs()
        File(dir, "revokt-engine/build.gradle.kts").writeText(
            """
            plugins { `java-library` }
            group = "dev.revokt"
            // JDK 17 bytecode, as the real revokt-engine-jvm variant (the jvm-library side resolves for 17).
            tasks.withType<JavaCompile>().configureEach { options.release.set(17) }
            """.trimIndent(),
        )
        // A published oracle would be dev.revokt:revokt-oracle* (#118: today its Panama binding is a revokt-engine compilation
        // that exists only under -Prevokt.native and is in no publication).
        File(dir, "revokt-oracle").mkdirs()
        File(dir, "revokt-oracle/build.gradle.kts").writeText(
            """
            plugins { `java-library` }
            group = "dev.revokt"
            tasks.withType<JavaCompile>().configureEach { options.release.set(17) }
            """.trimIndent(),
        )
        File(dir, "revokt-jsse").mkdirs()
        File(dir, "revokt-jsse/build.gradle.kts").writeText(
            """
            plugins { id("revokt.jvm-library") }
            group = "dev.revokt"
            dependencies {
                $engineScope(project(":revokt-engine"))
                $extra
            }
            """.trimIndent(),
        )
        return dir
    }

    private fun runner(dir: File, vararg args: String): GradleRunner =
        GradleRunner.create().withProjectDir(dir).withPluginClasspath().withArguments(*args, "--offline", "--stacktrace")

    /**
     * `verifyDependencyScopes` on the probe's revokt-jsse, without generating its POM and module file (which resolves its
     * classpath, which an offline probe cannot lock); VerifyDependencyScopesTaskTest covers the scan of those files.
     */
    private fun scopes(dir: File): GradleRunner =
        runner(
            dir,
            ":revokt-jsse:verifyDependencyScopes",
            "-x", ":revokt-jsse:generatePomFileForMavenPublication",
            "-x", ":revokt-jsse:generateMetadataFileForMavenPublication",
        )

    @Test
    fun `revokt-engine as api in revokt-jsse passes verifyDependencyScopes`() {
        val dir = project("api")
        try {
            val result = scopes(dir).build()
            assertEquals(TaskOutcome.SUCCESS, result.task(":revokt-jsse:verifyDependencyScopes")?.outcome, result.output)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `revokt-engine as implementation in revokt-jsse fails verifyDependencyScopes`() {
        val dir = project("implementation")
        try {
            val result = scopes(dir).buildAndFail()
            assertEquals(TaskOutcome.FAILED, result.task(":revokt-jsse:verifyDependencyScopes")?.outcome, result.output)
            assertTrue(result.output.contains("revokt-engine must be api in revokt-jsse"), result.output)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `an oracle reached from a published module fails verifyDependencyScopes`() {
        for (scope in listOf("implementation", "runtimeOnly", "api")) {
            val dir = project("api", "$scope(project(\":revokt-oracle\"))")
            try {
                val result = scopes(dir).buildAndFail()
                assertEquals(TaskOutcome.FAILED, result.task(":revokt-jsse:verifyDependencyScopes")?.outcome, result.output)
                assertTrue(result.output.contains("oracles are tools, never shipped"), result.output)
            } finally {
                dir.deleteRecursively()
            }
        }
    }

    @Test
    fun `jvm-library wires the type-resolved detekt tasks, animal-sniffer and the POM licence check to check`() {
        val dir = project("api")
        try {
            // The POM itself is generated and read by the real module's check (its lockfile resolves); here only the wiring.
            val result = runner(dir, ":revokt-jsse:check", "--dry-run").build()
            for (task in listOf("detektMain", "detektTest", "animalsnifferMain", "generatePomFileForMavenPublication", "verifyPomLicenses", "verifyDependencyScopes")) {
                assertTrue(result.output.contains(":revokt-jsse:$task SKIPPED"), "check does not run $task:\n${result.output}")
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
