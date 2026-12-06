// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.json

import dev.revokt.RevoktLimits
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Spec §9.1 harness, `-max_len` = the target's cap + 1, for the JSON targets (#100). build-logic's `fuzzTargets` reads
 * each target's `-max_len` as a number from its source, as fuzz.yml passes it, and cannot evaluate a constant of this
 * module; so this test keeps that number at `RevoktLimits.MAX_JSON_BYTES` + 1 in both sources, and a change of the cap
 * fails here until the targets follow it. It reads the sources from the module directory, jvmTest's working directory;
 * the jvmOracle source is read as text, so the check runs in the PR tier too.
 */
class JsonFuzzLimitsTest {
    private val maxLen = Regex("""-max_len=(\d+)""")

    @Test
    fun `the JSON targets name -max_len as the JSON cap + 1`() {
        for (source in SOURCES) {
            val values = maxLen.findAll(File(source).readText()).map { it.groupValues[1].toLong() }.toSet()
            assertEquals(setOf(RevoktLimits.MAX_JSON_BYTES + 1), values, source)
        }
    }

    private companion object {
        val SOURCES =
            listOf(
                "src/jvmTest/kotlin/dev/revokt/engine/json/JsonFuzzTest.kt",
                "src/jvmOracle/kotlin/dev/revokt/engine/json/JsonDifferentialFuzzTest.kt",
            )
    }
}
