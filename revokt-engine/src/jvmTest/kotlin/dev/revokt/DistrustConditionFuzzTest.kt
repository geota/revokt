// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import com.code_intelligence.jazzer.junit.FuzzTest

/**
 * Spec §9.1 target "the distrust condition's compiled form" (§4.1): over any text [DistrustCondition.parse] either
 * throws [IllegalArgumentException] or gives a condition that some input matches and some input does not, whose
 * `toJson()` parses back to an equal condition with the same `toJson()`. Then the input's first bits are taken as a table: it
 * is refused exactly when its effective table is empty or full, and otherwise answers as the table does. With
 * `JAZZER_FUZZ` unset JUnit replays `DistrustConditionFuzzTestInputs/`; the nightly job runs it with `-max_len=16385`, the
 * 16 KiB cap + 1.
 */
@OptIn(RevoktInternalApi::class)
class DistrustConditionFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun parse(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private val CURVES = KeyAlgorithm.entries.filter { it.name.startsWith("EC_") }

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val condition =
                try {
                    DistrustCondition.parse(data.decodeToString())
                } catch (_: IllegalArgumentException) {
                    null
                }
            if (condition != null) check(condition)
            table(data)
        }

        private fun check(condition: DistrustCondition) {
            val answers =
                KeyAlgorithm.entries.flatMap { key ->
                    listOf(true, false).flatMap { issuer ->
                        listOf(true, false).map { condition.distrusts(key, issuer, it) }
                    }
                }
            check(true in answers && false in answers) { "an effective table that is empty or full" }
            val json = condition.toJson()
            val again = DistrustCondition.parse(json)
            check(again == condition && again.toJson() == json) { "the round trip differs" }
        }

        private fun table(data: ByteArray) {
            fun bit(
                key: KeyAlgorithm,
                issuer: Boolean,
                system: Boolean,
            ): Boolean {
                val i = key.ordinal * 4 + (if (issuer) 2 else 0) + (if (system) 1 else 0)
                return data.getOrElse(i / 8) { 0 }.toInt() shr (i % 8) and 1 == 1
            }

            fun effective(
                key: KeyAlgorithm,
                issuer: Boolean,
                system: Boolean,
            ): Boolean =
                if (key ==
                    KeyAlgorithm.EC_UNNAMED
                ) {
                    CURVES.any { bit(it, issuer, system) }
                } else {
                    bit(key, issuer, system)
                }
            val inputs =
                KeyAlgorithm.entries.flatMap { k ->
                    listOf(true, false).flatMap { i -> listOf(true, false).map { s -> Triple(k, i, s) } }
                }
            val expected = inputs.map { (k, i, s) -> effective(k, i, s) }
            val condition =
                try {
                    DistrustCondition.compiled("fuzz", ::bit)
                } catch (_: IllegalArgumentException) {
                    null
                }
            check((condition == null) == (true !in expected || false !in expected)) { "refused: ${condition == null}" }
            if (condition == null) return
            check(inputs.map { (k, i, s) -> condition.distrusts(k, i, s) } == expected) { "the table differs" }
            check(condition)
        }
    }
}
