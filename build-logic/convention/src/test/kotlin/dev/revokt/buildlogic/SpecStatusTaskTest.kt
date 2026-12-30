// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import org.gradle.testfixtures.ProjectBuilder
import kotlin.test.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SpecStatusTaskTest {
    private fun task(): SpecStatusTask {
        val project = ProjectBuilder.builder().build()
        return project.tasks.register("specStatusProbe", SpecStatusTask::class.java).get()
    }

    @Test
    fun `fixture ids are read from one §9 bullet in order, bold or plain, until the next bullet`() {
        val spec = """
            - **Data-path fixtures** ((a), (b) and (d) are 0.2 gates): (a) changeset older → x; (b) coverage; (c) mirror; **(s2)** stuffed;
              more text (d) again (a) repeated
            - **Verifier**: OID harvest (z) not part of the list
        """.trimIndent()
        assertEquals(listOf("a", "b", "d", "c", "s2"), task().fixtureIds(spec, "- **Data-path fixtures**"))
    }

    @Test
    fun `a row whose tests all say part is listed in part and not counted, until one covers the row (#162)`() {
        val root = kotlin.io.path.createTempDirectory("spec-status").toFile()
        try {
            val plan = root.resolve("plan.md").apply { writeText("- **Walker fixtures**: (a) x; (b) y; (c) z; (d) w\n") }
            val core = root.resolve("core.md").apply { writeText("") }
            val tests = root.resolve("src/FixtureTest.kt").apply { parentFile.mkdirs() }
            tests.writeText("fun `walker (a) whole`() fun `walker (b, part) the walk`() fun `walker (c, part) x`() fun `walker (c) y`()")
            val written = root.resolve("status.md")
            task().apply {
                spec.set(core)
                testPlan.set(plan)
                testRoots.from(root.resolve("src"))
                output.set(written)
                checkOnly.set(false)
                rootDir.set(root)
                run()
            }
            val lines = written.readLines()
            assertTrue("## walker fixtures: 2 / 4 implemented, 1 in part" in lines, lines.joinToString("\n"))
            assertEquals(listOf("- [x] (a)", "- [ ] (b), in part", "- [x] (c)", "- [ ] (d)"), lines.filter { it.startsWith("- [") })
            assertTrue("- implemented-fixtures: 2" in lines)
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `milestone rows come from the §11 table`() {
        val spec = """
            | Release | Scope | Estimate |
            |---|---|---|
            | 0.1 | engine scaffold | 5 weeks |
            | 0.2 | walker | 4 weeks |
            not a row
        """.trimIndent()
        assertEquals(listOf("0.1" to "engine scaffold", "0.2" to "walker"), task().milestoneRows(spec))
    }

    @Test
    fun `the committed test plan holds both fixture lists and the core holds the milestone table (#216)`() {
        // The test's working directory is build-logic/convention.
        val plan = File("../../docs/spec/test-plan.md").readText()
        val core = File("../../docs/spec/revokt-spec.md").readText()
        assertTrue(task().fixtureIds(plan, "- **Data-path fixtures**").isNotEmpty())
        assertTrue(task().fixtureIds(plan, "- **Walker fixtures**").size >= 40)
        assertEquals(emptyList(), task().fixtureIds(core, "- **Walker fixtures**"))
        assertEquals(listOf("0.1", "0.2", "0.3"), task().milestoneRows(core).map { it.first }.take(3))
    }
}
