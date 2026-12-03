// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import com.android.build.api.dsl.LibraryExtension
import org.gradle.api.GradleException
import org.gradle.api.Project
import org.gradle.api.Task
import org.gradle.api.internal.project.ProjectInternal
import org.gradle.api.provider.Provider
import org.gradle.api.tasks.TaskCollection
import org.gradle.api.tasks.testing.Test
import org.gradle.api.tasks.testing.junit.JUnitOptions
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Timeout
import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.test.Test as KTest

/**
 * The android-library convention (CONTRIBUTING §3, #378) configures minSdk 28, the catalog's compileSdk, the consumer R8
 * rules file, androidx.test's AndroidJUnitRunner (#385), lint `NewApi` fatal and Robolectric offline, and wires its
 * gates to `check`. Configuration only, in process (`ProjectBuilder`, with the validator on a root project as in the
 * real build) and with no Android SDK: AGP configures without one, and only resolving a task graph that reaches its
 * compile tasks needs the SDK. In process rather than through a TestKit daemon, which loads AGP's classpath too slowly
 * on a shared CI runner for the 60 s limit.
 */
class AndroidLibraryPluginFunctionalTest {
    private fun withProject(dependency: Pair<String, String>? = null, body: (Project) -> Unit) {
        val dir = Files.createTempDirectory("revokt-android").toFile()
        try {
            File(dir, "detekt.yml").writeText("build:\n  maxIssues: 0\n")
            val root = ProjectBuilder.builder().withProjectDir(dir).withName("probe").build()
            val moduleDir = File(dir, "revokt-android").apply { mkdirs() }
            File(moduleDir, "consumer-rules.pro").writeText("# probe\n")
            val module = ProjectBuilder.builder().withParent(root).withName("revokt-android").withProjectDir(moduleDir).build()
            root.pluginManager.apply("org.jetbrains.kotlinx.binary-compatibility-validator")
            module.pluginManager.apply(AndroidLibraryPlugin::class.java)
            module.extensions.getByType(LibraryExtension::class.java).namespace = "dev.revokt.android"
            dependency?.let { (configuration, notation) -> module.dependencies.add(configuration, notation) }
            // AGP creates the variants and their tasks in afterEvaluate.
            (module as ProjectInternal).evaluate()
            body(module)
        } finally {
            dir.deleteRecursively()
        }
    }

    /** Task names of declared dependencies, without resolving a task graph. */
    private fun names(o: Any?): List<String> = when (o) {
        is Task -> listOf(o.name)
        is TaskCollection<*> -> o.map { it.name }
        is Provider<*> -> names(o.get())
        is Iterable<*> -> o.flatMap { names(it) }
        is String -> listOf(o)
        else -> emptyList()
    }

    @KTest
    @Timeout(60, unit = TimeUnit.SECONDS)
    fun `android-library sets minSdk 28, compileSdk 36, the consumer rules, AndroidJUnitRunner, NewApi fatal and Robolectric offline`() {
        withProject { module ->
            val android = module.extensions.getByType(LibraryExtension::class.java)
            assertEquals(28, android.defaultConfig.minSdk)
            assertEquals(36, android.compileSdk)
            assertEquals(listOf("consumer-rules.pro"), android.defaultConfig.consumerProguardFiles.map { it.name })
            assertTrue("NewApi" in android.lint.fatal, "NewApi is not fatal: ${android.lint.fatal}")
            assertTrue(android.lint.abortOnError)
            assertEquals("androidx.test.runner.AndroidJUnitRunner", android.defaultConfig.testInstrumentationRunner)
            val runner = module.configurations.getByName("androidTestImplementation").dependencies.map { "${it.group}:${it.name}" }
            assertEquals(listOf("androidx.test:runner"), runner, "the test APK's one androidx.test dependency")
            val unitTests = module.tasks.withType(Test::class.java).toList()
            assertEquals(listOf("testDebugUnitTest"), unitTests.map { it.name })
            for (t in unitTests) {
                assertTrue(t.options is JUnitOptions, "${t.name} does not run on JUnit 4, Robolectric's runner: ${t.options}")
                assertEquals("true", t.systemProperties["robolectric.offline"], t.name)
                val dir = t.jvmArgumentProviders.flatMap { it.asArguments() }.single { it.startsWith("-Drobolectric.dependency.dir=") }
                assertTrue(dir.endsWith("/build/robolectric/android-all"), dir)
                assertTrue("syncRobolectricAndroidAll" in t.dependsOn.flatMap { names(it) }, "${t.name} does not depend on the android-all sync")
            }
        }
    }

    @KTest
    @Timeout(60, unit = TimeUnit.SECONDS)
    fun `android-library wires lint, the unit tests, the API check, detekt, ktlint, the POM licence check and the scope check to check`() {
        withProject { module ->
            val check = module.tasks.getByName("check").dependsOn.flatMap { names(it) }.toSortedSet()
            for (task in listOf("lint", "test", "apiCheck", "detekt", "ktlintMainSourceSetCheck", "verifyPomLicenses", "verifyDependencyScopes")) {
                assertTrue(task in check, "check does not depend on $task: $check")
            }
        }
    }

    @KTest
    @Timeout(60, unit = TimeUnit.SECONDS)
    fun `android-library's verifyDependencyScopes refuses OkHttp outside revokt-okhttp`() {
        withProject("api" to "com.squareup.okhttp3:okhttp:4.12.1") { module ->
            val task = module.tasks.getByName("verifyDependencyScopes") as VerifyDependencyScopesTask
            val failure = assertFailsWith<GradleException> { task.verify() }
            assertTrue(failure.message.orEmpty().contains("that client belongs only in revokt-okhttp*"), failure.message)
        }
    }
}
