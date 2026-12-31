// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.zip.ZipFile

/**
 * The Baseline Profile revokt-android ships (spec §6.4, `src/main/baseline-prof.txt`). The app's build drops a rule that
 * matches nothing without a word, so a renamed package would leave the profile silently.
 */
class BaselineProfileTest {
    private val rules =
        File("src/main/baseline-prof.txt").readLines().filter { it.isNotBlank() && !it.startsWith("#") }

    /** The profiled packages, each with whether the packages under it are profiled too. */
    private val profiled =
        rules.filter { it.startsWith("L") }.associate { rule ->
            val pattern = rule.removePrefix("L").removeSuffix(";")
            pattern.substringBeforeLast('/') to pattern.endsWith("/**")
        }

    /** Where this module's test classes are: they share the artifacts' packages and must not stand in for them. */
    private val ownClasses =
        File(checkNotNull(javaClass.protectionDomain?.codeSource?.location) { "no code source" }.toURI()).absoluteFile

    /** The packages of revokt's artifacts on the class path, without the test-only ones. */
    private val packages =
        checkNotNull(System.getProperty("java.class.path"))
            .split(File.pathSeparator)
            .map(::File)
            .filterNot { it.absoluteFile == ownClasses }
            .flatMap(::classFiles)
            .filter { it.startsWith("dev/revokt/") }
            .map { it.substringBeforeLast('/') }
            .filterNot { name -> TEST_ONLY.any { name == it || name.startsWith("$it/") } }
            .toSet()

    @Test
    fun `each package has a class rule and a method rule`() {
        val expected = profiled.flatMap { (name, deep) -> rulesOf(name + if (deep) "/**" else "/*") }
        assertEquals(expected, rules)
    }

    @Test
    fun `each rule matches a package that exists`() {
        assertEquals(emptySet<String>(), profiled.keys - packages)
    }

    @Test
    fun `each package is profiled or left out on purpose`() {
        val covered =
            packages.filter { name ->
                name in profiled || profiled.any { (parent, deep) -> deep && name.startsWith("$parent/") }
            }
        assertTrue("found no package", packages.isNotEmpty())
        assertEquals(NOT_PROFILED, packages - covered.toSet())
    }

    private fun rulesOf(pattern: String) = listOf("L$pattern;", "HSPL$pattern;->**(**)**")

    private fun classFiles(entry: File): List<String> {
        val names =
            when {
                entry.isDirectory -> entry.walk().map { it.relativeTo(entry).path }.toList()
                entry.extension == "jar" -> ZipFile(entry).use { zip -> zip.entries().toList().map { it.name } }
                else -> emptyList()
            }
        return names.filter { it.endsWith(".class") }
    }

    private companion object {
        /** What only a sync or an optional source runs. */
        val NOT_PROFILED =
            setOf(
                "dev/revokt/android/fetch",
                "dev/revokt/engine/crlset",
                "dev/revokt/engine/fetch",
                "dev/revokt/jsse/fetch",
            )

        /** On this class path for other tests: the fixtures, the generated test classes, and the Ktor binding. */
        val TEST_ONLY = listOf("dev/revokt/testing", "dev/revokt/android/test", "dev/revokt/ktor")
    }
}
