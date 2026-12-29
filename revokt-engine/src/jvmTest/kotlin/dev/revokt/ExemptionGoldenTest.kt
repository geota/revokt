// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.ExemptionTables.context
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * Spec §4.3: an exemption an app holds keeps its answers in every later release. `golden.txt` has the JSON each release
 * wrote, and what it lifts for the fixed [CASES]. A release adds blocks and changes none.
 */
class ExemptionGoldenTest {
    private val blocks: List<List<String>> =
        assertNotNull(javaClass.getResource("/dev/revokt/exemption/golden.txt"))
            .readText()
            .trim()
            .split("\n\n")
            .map { it.lines().filterNot { line -> line.startsWith("#") } }
            .filter { it.isNotEmpty() }

    @Test
    fun `the JSON of every release loads, is written back the same, and lifts the same`() {
        assertEquals(5, blocks.size)
        for (block in blocks) {
            val exemption = CompiledExemption.parse(block[0])
            assertEquals(block[0], exemption.toJson())
            val lifts = CASES.mapValues { (_, c) -> if (exemption.isExempt(c)) "x" else "-" }
            assertEquals(block.drop(1), lifts.map { (name, answer) -> "$name $answer" }, block[0])
        }
    }

    private companion object {
        /** The names are the file's: the host, the root and whether only the platform completed the path. */
        val CASES: Map<String, ExemptionContext> =
            linkedMapOf(
                "company-host-and-root" to context("git.corp.example", ExemptionTables.A),
                "company-host-other-root" to context("git.corp.example", ExemptionTables.OTHER),
                "company-host-unplaced-root" to context("git.corp.example", ExemptionTables.A, placed = false),
                "company-host-platform-only" to context("git.corp.example", reason = PathReason.PLATFORM_ONLY),
                "other-host-company-root" to context("git.corp.example.test", ExemptionTables.A),
                "other-host-platform-only" to context("git.corp.example.test", reason = PathReason.PLATFORM_ONLY),
                "address-company-root" to context("192.0.2.1", ExemptionTables.A),
                "no-host-company-root" to context(null, ExemptionTables.A),
                "named-host-no-root" to context("legacy.example"),
            )
    }
}
