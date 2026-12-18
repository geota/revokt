// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import org.gradle.api.GradleException
import org.gradle.api.Project
import org.gradle.api.tasks.JavaExec
import org.gradle.kotlin.dsl.named
import org.gradle.testfixtures.ProjectBuilder
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class FuzzTargetsTest {
    private fun read(text: String) = FuzzTargets.read("m", ":m", "jvmTest", "m/src/jvmTest/kotlin/T.kt", text)

    private fun tree(files: Map<String, String>, body: (File) -> Unit) {
        val dir = Files.createTempDirectory("fuzz-targets").toFile()
        try {
            for ((path, text) in files) dir.resolve(path).apply { parentFile.mkdirs() }.writeText(text.trimIndent())
            body(dir)
        } finally {
            dir.deleteRecursively()
        }
    }

    /**
     * A root with [kmp] modules and [plainJvm] ones, marked as their convention plugins mark them when they register the
     * drivers, and [other] modules that register none (an Android module, or one on the Kotlin JVM plugin alone such as
     * revokt-engine-upki), each `path` to its directory.
     */
    private fun root(
        dir: File,
        kmp: Map<String, String>,
        plainJvm: Map<String, String> = emptyMap(),
        other: Map<String, String> = emptyMap(),
    ): Project {
        val root = ProjectBuilder.builder().withProjectDir(dir).build()
        for ((path, module) in kmp + plainJvm + other) {
            val p = ProjectBuilder.builder().withParent(root).withName(path.removePrefix(":")).withProjectDir(dir.resolve(module)).build()
            if (path in kmp) p.markFuzzDrivers(FuzzDrivers.KMP)
            if (path in plainJvm) p.markFuzzDrivers(FuzzDrivers.JVM)
        }
        return root
    }

    @Test
    fun `the task lists exactly the @FuzzTest methods of the modules' jvmTest, jvmOracle and plain-JVM test sources`() {
        val files = mapOf(
            "mod-a/src/jvmTest/kotlin/x/y/AFuzzTest.kt" to """
                package x.y

                /**
                 * Not a target: a KDoc @FuzzTest mention. The nightly job runs it with `-max_len=4097 -timeout=1`.
                 */
                class AFuzzTest {
                    @FuzzTest(maxDuration = "60s")
                    fun one(data: ByteArray) {
                        fuzzerTestOneInput(data)
                    }

                    @FuzzTest
                    fun two(data: ByteArray) = Unit

                    @Test
                    fun notOne() = Unit
                }
            """,
            "mod-a/src/jvmTest/kotlin/x/y/Plain.kt" to """
                package x.y

                // see @FuzzTest in AFuzzTest
                class Plain {
                    fun helper() = Unit
                }
            """,
            "mod-a/src/jvmMain/kotlin/x/Main.kt" to """
                package x

                class Main {
                    @FuzzTest
                    fun notInJvmTest(data: ByteArray) = Unit
                }
            """,
            "mod-b/src/jvmTest/kotlin/BFuzzTest.kt" to """
                internal class BFuzzTest {
                    @FuzzTest fun go(data: ByteArray) = Unit
                }
            """,
            "mod-b/src/jvmOracle/kotlin/p/COracleFuzzTest.kt" to """
                package p

                /** Against the oracle in process, `-max_len=65537`. */
                class COracleFuzzTest {
                    @FuzzTest
                    fun differential(data: ByteArray) = Unit
                }
            """,
            // A plain-JVM module whose Gradle path is not its directory (settings' projectDir), as :revokt-denylist's.
            "data/plain/src/test/kotlin/d/DFuzzTest.kt" to """
                package d

                /** `-max_len=16777217`. */
                class DFuzzTest {
                    @FuzzTest(maxDuration = "60s")
                    fun read(data: ByteArray) = Unit

                    @Test
                    fun notOne() = Unit
                }
            """,
            "data/plain/src/main/kotlin/d/Main.kt" to """
                package d

                class Main {
                    @FuzzTest
                    fun notInTest(data: ByteArray) = Unit
                }
            """,
            // An ordinary unit test of a module without fuzz drivers (as revokt-android-work's FixtureFeed under
            // -Prevokt.ci), naming two values of a flag: not a target source, so neither aborts discovery.
            "android/src/test/kotlin/e/FixtureFeed.kt" to """
                package e

                /** Feeds -max_len=1 and -max_len=2 worth of fixtures. */
                class FixtureFeed {
                    @Test
                    fun feeds() = Unit
                }
            """,
        )
        tree(files) { dir ->
            val root =
                root(
                    dir,
                    kmp = mapOf(":mod-a" to "mod-a", ":mod-b" to "mod-b"),
                    plainJvm = mapOf(":revokt-plain" to "data/plain"),
                    other = mapOf(":android" to "android"),
                )
            root.registerFuzzTargets().get().write()
            assertEquals(
                """
                    [
                      {"name": "AFuzzTest.one", "project": ":mod-a", "module": "mod-a", "task": "jvmTest", "class": "x.y.AFuzzTest", "method": "one", "source": "mod-a/src/jvmTest/kotlin/x/y/AFuzzTest.kt", "maxLen": 4097, "timeout": 1, "oracle": false},
                      {"name": "AFuzzTest.two", "project": ":mod-a", "module": "mod-a", "task": "jvmTest", "class": "x.y.AFuzzTest", "method": "two", "source": "mod-a/src/jvmTest/kotlin/x/y/AFuzzTest.kt", "maxLen": 4097, "timeout": 1, "oracle": false},
                      {"name": "BFuzzTest.go", "project": ":mod-b", "module": "mod-b", "task": "jvmTest", "class": "BFuzzTest", "method": "go", "source": "mod-b/src/jvmTest/kotlin/BFuzzTest.kt", "maxLen": null, "timeout": 10, "oracle": false},
                      {"name": "COracleFuzzTest.differential", "project": ":mod-b", "module": "mod-b", "task": "jvmOracleTest", "class": "p.COracleFuzzTest", "method": "differential", "source": "mod-b/src/jvmOracle/kotlin/p/COracleFuzzTest.kt", "maxLen": 65537, "timeout": 10, "oracle": true},
                      {"name": "DFuzzTest.read", "project": ":revokt-plain", "module": "data/plain", "task": "test", "class": "d.DFuzzTest", "method": "read", "source": "data/plain/src/test/kotlin/d/DFuzzTest.kt", "maxLen": 16777217, "timeout": 10, "oracle": false}
                    ]

                """.trimIndent(),
                dir.resolve("build/fuzz/targets.json").readText(),
            )
        }
    }

    @Test
    fun `a target in a module without its source set's drivers, or in no module, fails`() {
        val target = "class T {\n    @FuzzTest\n    fun a(data: ByteArray) = Unit\n}\n"
        val cases =
            listOf(
                // A Kotlin Multiplatform module's src/test/kotlin, which its jvmTest never runs.
                "kmp/src/test/kotlin/T.kt" to ":kmp registers the KMP fuzz drivers",
                // A plain-JVM module's src/jvmTest/kotlin, which the Kotlin JVM plugin never compiles.
                "plain/src/jvmTest/kotlin/T.kt" to ":plain registers the JVM fuzz drivers",
                // A module on the Kotlin JVM plugin alone (revokt-engine-upki), whose finding nothing could replay.
                "upki/src/test/kotlin/T.kt" to ":upki registers no fuzz drivers",
            )
        for ((source, message) in cases) {
            tree(mapOf(source to target)) { dir ->
                val root = root(dir, kmp = mapOf(":kmp" to "kmp"), plainJvm = mapOf(":plain" to "plain"), other = mapOf(":upki" to "upki"))
                val failure = assertFailsWith<GradleException>(source) { root.registerFuzzTargets().get().write() }
                assertContains(failure.message.orEmpty(), message, message = source)
            }
        }
        // A directory no module owns (the task reads only the modules' directories; scan checks it all the same).
        tree(mapOf("stray/src/jvmTest/kotlin/T.kt" to target)) { dir ->
            val failure = assertFailsWith<GradleException> { FuzzTargets.scan(dir, listOf(dir.resolve("stray/src/jvmTest/kotlin/T.kt")), emptyMap(), emptyMap()) }
            assertContains(failure.message.orEmpty(), "not in a module's directory")
        }
    }

    @Test
    fun `a plain-JVM module gets the drivers, run like its test task`() {
        tree(emptyMap()) { dir ->
            val module = root(dir, kmp = emptyMap(), other = mapOf(":plain" to "plain")).project(":plain")
            module.pluginManager.apply("org.jetbrains.kotlin.jvm")
            module.tasks.named<org.gradle.api.tasks.testing.Test>("test") { systemProperty("revokt.example", "x") }
            module.registerJvmFuzzDrivers()
            assertEquals("JVM", module.extensions.extraProperties[FUZZ_DRIVERS_PROPERTY])
            for (name in listOf("fuzzMinimize", "fuzzMerge", "fuzzReplay")) {
                val driver = module.tasks.named<JavaExec>(name).get()
                assertEquals("com.code_intelligence.jazzer.Jazzer", driver.mainClass.get(), name)
                assertEquals("x", driver.systemProperties["revokt.example"], name)
                assertEquals("256m", driver.maxHeapSize, name)
            }
        }
    }

    @Test
    fun `a flag outside its bounds or not a whole decimal number fails`() {
        val target = "class T {\n    @FuzzTest\n    fun a(data: ByteArray) = Unit\n}\n"
        val bad =
            listOf(
                "-timeout=0", "-timeout=3601", "-max_len=0", "-max_len=2147483648", "-max_len=99999999999999999999",
                // Read leniently before #587: -1 as the default timeout, 1.5 as 1, +5 and 010 as 5 and 10.
                "-timeout=-1", "-max_len=1.5", "-timeout=", "-max_len=+5", "-timeout=010", "-max_len=4097.", "-timeout=1e3",
                "-max_len=\u0663",
            )
        for (flags in bad) {
            val e = assertFailsWith<GradleException>(flags) { read("$target// $flags\n") }
            assertContains(e.message.orEmpty(), flags)
        }
        assertEquals(listOf(3600 to 2147483647L), read("$target// -timeout=3600 -max_len=2147483647\n").map { it.timeout to it.maxLen })
        // The value ends at the space, backtick, comma or parenthesis after it.
        assertEquals(listOf(5 to 4097L), read("$target/** Runs with `-max_len=4097`, (-timeout=5) */\n").map { it.timeout to it.maxLen })
        assertEquals(listOf(5 to 65537L), read("$target// -max_len=65537, -timeout=5\n").map { it.timeout to it.maxLen })
    }

    @Test
    fun `a file naming two values of one flag fails`() {
        val text = "class T {\n    @FuzzTest\n    fun a(data: ByteArray) = Unit\n}\n// -max_len=4097 and -max_len=65537\n"
        assertFailsWith<GradleException> { read(text) }
    }

    @Test
    fun `an annotation between @FuzzTest and its fun does not hide the target`() {
        val text = "class T {\n    @FuzzTest(maxDuration = \"60s\")\n    @Tag(\"slow\")\n    fun a(data: ByteArray) = Unit\n}\n"
        assertEquals(listOf("T.a"), read(text).map { it.name })
    }

    @Test
    fun `a @FuzzTest outside a top-level class fails`() {
        val text = "@FuzzTest\nfun top(data: ByteArray) = Unit\n"
        assertFailsWith<GradleException> { read(text) }
    }

    @Test
    fun `a backticked target name fails`() {
        val text = "class T {\n    @FuzzTest\n    fun `reads anything`(data: ByteArray) = Unit\n}\n"
        assertFailsWith<GradleException> { read(text) }
    }

    @Test
    fun `two targets with one Class·method name fail`() {
        val files = mapOf(
            "m/src/jvmTest/kotlin/p/T.kt" to "package p\nclass T {\n    @FuzzTest\n    fun a(data: ByteArray) = Unit\n}\n",
            "m/src/jvmTest/kotlin/q/T.kt" to "package q\nclass T {\n    @FuzzTest\n    fun a(data: ByteArray) = Unit\n}\n",
        )
        tree(files) { dir ->
            assertFailsWith<GradleException> { FuzzTargets.scan(dir, dir.walk().filter { it.isFile }.toList(), mapOf("m" to ":m"), mapOf("m" to "KMP")) }
        }
    }
}
