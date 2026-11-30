// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Timeout
import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * TestKit (CONTRIBUTING §3, #378): the android-library convention configures minSdk 26, the catalog's compileSdk, the
 * consumer R8 rules file, lint `NewApi` fatal and Robolectric offline, and wires its gates to `check`. Configuration
 * only, with no Android SDK in the environment and offline, as `./gradlew check` runs (CONTRIBUTING §6).
 */
class AndroidLibraryPluginFunctionalTest {
    /** A root on the API-dump validator, as the real root is, and one `revokt-android` on the convention. */
    private fun project(dependency: String = ""): File {
        val dir = Files.createTempDirectory("revokt-android").toFile()
        File(dir, "settings.gradle.kts").writeText(
            """
            dependencyResolutionManagement { repositories { google(); mavenCentral() } }
            rootProject.name = "probe"
            include(":revokt-android")
            """.trimIndent(),
        )
        File(dir, "build.gradle.kts").writeText(
            """
            plugins { id("org.jetbrains.kotlinx.binary-compatibility-validator") }
            """.trimIndent(),
        )
        File(dir, "detekt.yml").writeText("build:\n  maxIssues: 0\n")
        File(dir, "gradle.properties").writeText("org.gradle.java.installations.auto-download=false\n")
        File(dir, "revokt-android").mkdirs()
        File(dir, "revokt-android/consumer-rules.pro").writeText("# probe\n")
        File(dir, "revokt-android/build.gradle.kts").writeText(
            """
            plugins { id("revokt.android-library") }
            group = "dev.revokt"
            android { namespace = "dev.revokt.android" }
            dependencies { $dependency }

            // Read after AGP has registered the variants' tasks. Declared dependencies only: resolving a task graph that
            // reaches AGP's compile tasks needs the SDK.
            fun names(o: Any?): List<String> = when (o) {
                is Task -> listOf(o.name)
                is TaskCollection<*> -> o.map { it.name }
                is Provider<*> -> names(o.get())
                is Iterable<*> -> o.flatMap { names(it) }
                is String -> listOf(o)
                else -> emptyList()
            }
            tasks.register("probe") {
                val lib = android
                val unitTests = tasks.withType<Test>()
                val check = tasks.named("check")
                doLast {
                    println("check=" + check.get().dependsOn.flatMap { names(it) }.toSortedSet())
                    println("minSdk=" + lib.defaultConfig.minSdk)
                    println("compileSdk=" + lib.compileSdk)
                    println("consumerRules=" + lib.defaultConfig.consumerProguardFiles.map { it.name })
                    println("fatal=" + lib.lint.fatal.sorted())
                    println("abortOnError=" + lib.lint.abortOnError)
                    for (t in unitTests.sortedBy { it.name }) {
                        val args = t.jvmArgumentProviders.flatMap { it.asArguments() }
                        println(t.name + " offline=" + t.systemProperties["robolectric.offline"] +
                            " dir=" + args.single { it.startsWith("-Drobolectric.dependency.dir=") }.substringAfterLast("/build/") +
                            " dependsOnSync=" + t.dependsOn.flatMap { names(it) }.contains("syncRobolectricAndroidAll"))
                    }
                }
            }
            """.trimIndent(),
        )
        return dir
    }

    /** No Android SDK reachable: the environment without ANDROID_HOME and ANDROID_SDK_ROOT, and no local.properties. */
    private fun runner(dir: File, vararg args: String): GradleRunner =
        GradleRunner.create()
            .withProjectDir(dir)
            .withPluginClasspath()
            .withEnvironment(System.getenv().filterKeys { it != "ANDROID_HOME" && it != "ANDROID_SDK_ROOT" })
            .withArguments(*args, "--offline", "--stacktrace", "--no-configuration-cache")

    @Test
    @Timeout(60, unit = TimeUnit.SECONDS)
    fun `android-library sets minSdk 26, compileSdk 36, the consumer rules, NewApi fatal and Robolectric offline`() {
        val dir = project()
        try {
            val out = runner(dir, ":revokt-android:probe", "-q").build().output
            for (line in listOf(
                "minSdk=26",
                "compileSdk=36",
                "consumerRules=[consumer-rules.pro]",
                "abortOnError=true",
                "testDebugUnitTest offline=true dir=robolectric/android-all dependsOnSync=true",
            )) {
                assertTrue(out.lines().contains(line), "missing `$line` in:\n$out")
            }
            assertTrue(out.lines().any { it.startsWith("fatal=") && "NewApi" in it }, "NewApi is not fatal:\n$out")
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    @Timeout(60, unit = TimeUnit.SECONDS)
    fun `android-library wires lint, the unit tests, the API check, detekt, ktlint, the POM licence check and the scope check to check`() {
        val dir = project()
        try {
            val out = runner(dir, ":revokt-android:probe", "-q").build().output
            val check = out.lines().single { it.startsWith("check=") }
            for (task in listOf("lint", "test", "apiCheck", "detekt", "ktlintMainSourceSetCheck", "verifyPomLicenses", "verifyDependencyScopes")) {
                assertTrue(Regex("""[\[ ]$task[,\]]""").containsMatchIn(check), "check does not depend on $task: $check")
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    @Timeout(60, unit = TimeUnit.SECONDS)
    fun `android-library's verifyDependencyScopes refuses OkHttp outside revokt-okhttp`() {
        val dir = project("""api("com.squareup.okhttp3:okhttp:4.12.1")""")
        try {
            val result = runner(dir, ":revokt-android:verifyDependencyScopes").buildAndFail()
            assertEquals(TaskOutcome.FAILED, result.task(":revokt-android:verifyDependencyScopes")?.outcome, result.output)
            assertTrue(result.output.contains("that client belongs only in revokt-okhttp*"), result.output)
        } finally {
            dir.deleteRecursively()
        }
    }
}
