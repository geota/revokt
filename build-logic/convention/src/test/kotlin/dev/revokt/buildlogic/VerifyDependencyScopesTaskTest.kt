// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import org.gradle.api.GradleException
import org.gradle.testfixtures.ProjectBuilder
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * `verifyDependencyScopes`'s scan of the generated POMs and Gradle module files (#146): JMH or kotlinx-benchmark named in
 * a published file fails it, however it got there (a constraint, a platform, a BOM entry). In process, since a TestKit
 * probe cannot generate those files offline. And its rule for dev.cel (spec §3 "Dependency scopes").
 */
class VerifyDependencyScopesTaskTest {
    private fun task(dir: File, vararg files: Pair<String, String>): VerifyDependencyScopesTask {
        val project = ProjectBuilder.builder().withProjectDir(dir).withName("revokt-bom").build()
        val task = project.tasks.register("verifyDependencyScopes", VerifyDependencyScopesTask::class.java).get()
        task.projectName.set("revokt-bom")
        task.apiDependencies.set(emptySet())
        task.runtimeDependencies.set(emptySet())
        for ((path, text) in files) {
            val file = File(dir, path).apply { parentFile.mkdirs() }
            file.writeText(text)
            task.publicationFiles.from(file)
        }
        return task
    }

    private fun withDir(body: (File) -> Unit) {
        val dir = Files.createTempDirectory("revokt-scopes").toFile()
        try {
            body(dir)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `a BOM POM managing JMH fails`() = withDir { dir ->
        val pom = "<dependencyManagement><dependencies><dependency><groupId>org.openjdk.jmh</groupId>" +
            "<artifactId>jmh-core</artifactId><version>1.37</version></dependency></dependencies></dependencyManagement>"
        val failure = assertFailsWith<GradleException> { task(dir, "publications/bom/pom-default.xml" to pom).verify() }
        assertTrue(failure.message.orEmpty().contains("[pom-default.xml] of revokt-bom name JMH or kotlinx-benchmark"), failure.message)
    }

    @Test
    fun `a module file constraining kotlinx-benchmark's runtime fails`() = withDir { dir ->
        val module = """{"variants": [{"dependencyConstraints": [{"group": "org.jetbrains.kotlinx", "module": "kotlinx-benchmark-runtime"}]}]}"""
        val failure = assertFailsWith<GradleException> { task(dir, "publications/jvm/module.json" to module).verify() }
        assertTrue(failure.message.orEmpty().contains("[module.json]"), failure.message)
    }

    @Test
    fun `published files without them pass`() = withDir { dir ->
        val pom = "<dependencies><dependency><groupId>com.squareup.okio</groupId><artifactId>okio</artifactId></dependency></dependencies>"
        task(dir, "publications/jvm/pom-default.xml" to pom, "publications/jvm/module.json" to "{}").verify()
    }

    @Test
    fun `a declared JMH constraint fails before any file is read`() = withDir { dir ->
        val task = task(dir)
        task.constraints.set(setOf("org.openjdk.jmh:jmh-core"))
        val failure = assertFailsWith<GradleException> { task.verify() }
        assertTrue(failure.message.orEmpty().contains("declare [org.openjdk.jmh:jmh-core]"), failure.message)
    }

    @Test
    fun `dev-cel passes only as an implementation dependency of revokt-cel`() = withDir { dir ->
        val task = task(dir)
        task.runtimeDependencies.set(setOf("dev.cel:cel"))
        val elsewhere = assertFailsWith<GradleException> { task.verify() }
        assertTrue(elsewhere.message.orEmpty().contains("belongs only in revokt-cel*"), elsewhere.message)
        task.projectName.set("revokt-cel")
        task.verify()
        task.apiDependencies.set(setOf("dev.cel:cel"))
        val api = assertFailsWith<GradleException> { task.verify() }
        assertTrue(api.message.orEmpty().contains("[dev.cel:cel] is an api dependency of revokt-cel"), api.message)
    }

    @Test
    fun `netty passes only in revokt-netty`() = withDir { dir ->
        val task = task(dir)
        task.apiDependencies.set(setOf("io.netty:netty-handler"))
        val elsewhere = assertFailsWith<GradleException> { task.verify() }
        assertTrue(elsewhere.message.orEmpty().contains("belongs only in revokt-netty*"), elsewhere.message)
        task.projectName.set("revokt-netty")
        task.verify()
    }
}
