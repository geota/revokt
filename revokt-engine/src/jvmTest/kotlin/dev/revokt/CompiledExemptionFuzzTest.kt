// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.ExemptionTables.A
import dev.revokt.ExemptionTables.B
import dev.revokt.ExemptionTables.OTHER
import dev.revokt.ExemptionTables.compiled
import dev.revokt.ExemptionTables.context
import kotlin.random.Random
import kotlin.test.Test

/**
 * Spec §9.1 target "the compiled exemption's form" (§4.3): over any text [CompiledExemption.parse] either throws
 * [IllegalArgumentException] or gives an exemption that writes the same text again, that [DistrustCondition.parse] refuses,
 * and that lifts nothing where neither host nor root is known. Then the input's first bits are the answers of an exemption over a host, a root
 * and `path.platformOnly`: it is refused exactly when it lifts nothing or lifts a rule for a stranger, and otherwise lifts one
 * exactly where every value of what is not known would. With `JAZZER_FUZZ` unset JUnit replays
 * `CompiledExemptionFuzzTestInputs/`; the nightly job runs it with `-max_len=16385`, the 16 KiB cap + 1.
 */
@OptIn(RevoktInternalApi::class)
class CompiledExemptionFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun parse(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    @Test
    fun `generated exemptions lift exactly where every value tried would, one by one`() {
        val random = Random(20_270_101)
        var compiled = 0
        repeat(6_000) { n ->
            var bits = random.nextInt()
            // Fewer answers that lift, since most tables full of them lift a stranger's too.
            repeat(n % 4) { bits = bits and random.nextInt() }
            if (table(ByteArray(4) { (bits shr (8 * it)).toByte() })) compiled++
        }
        check(compiled > 2_000) { "only $compiled compiled" }
    }

    companion object {
        /** Each host the literals tell apart, the last one named by none. */
        private val HOSTS = listOf("a.corp.example", "b.corp.example", "corp.test", "other.test")
        private val ROOTS = listOf(A, B, OTHER)
        private val LITERALS = listOf("a.corp.example", "*.corp.example", "corp.test")

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val text = data.decodeToString()
            val exemption =
                try {
                    CompiledExemption.parse(text)
                } catch (_: IllegalArgumentException) {
                    null
                }
            if (exemption != null) {
                check(exemption.toJson() == text) { "another text is read as it" }
                check(exemption)
            }
            table(data)
        }

        private fun check(exemption: CompiledExemption) {
            val json = exemption.toJson()
            check(CompiledExemption.parse(json) == exemption) { "the round trip differs" }
            val condition =
                try {
                    DistrustCondition.parse(json)
                } catch (_: IllegalArgumentException) {
                    null
                }
            check(condition == null) { "it is a condition too" }
            for (reason in listOf(null, PathReason.PLATFORM_ONLY)) {
                for (blind in listOf(context(reason = reason), context("a:1", A, placed = false, reason = reason))) {
                    check(!exemption.isExempt(blind)) { "$json lifts a rule for an unknown host and root" }
                }
            }
        }

        /** The answer in [data] for one host, root and reason. */
        private fun bit(
            data: ByteArray,
            host: Int,
            root: Int,
            platformOnly: Boolean,
        ): Boolean {
            val i = (host * ROOTS.size + root) * 2 + if (platformOnly) 1 else 0
            return data.getOrElse(i / 8) { 0 }.toInt() shr (i % 8) and 1 == 1
        }

        /** The answers in [data] as an exemption; whether they are one. */
        private fun table(data: ByteArray): Boolean {
            val exemption = compiledOrNull(data)
            val both = listOf(false, true)
            val stranger = both.any { bit(data, 3, 2, it) }
            val never = HOSTS.indices.all { h -> ROOTS.indices.all { r -> both.none { bit(data, h, r, it) } } }
            check((exemption == null) == (stranger || never)) { "refused: ${exemption == null}" }
            if (exemption == null) return false
            for (host in HOSTS.indices + null) {
                for (root in ROOTS.indices + null) {
                    for (platformOnly in both) lifts(exemption, data, host, root, platformOnly)
                }
            }
            check(exemption)
            return true
        }

        private fun compiledOrNull(data: ByteArray): CompiledExemption? =
            try {
                compiled(LITERALS, listOf(A, B)) {
                    // A value the compiler gives for *.corp.example is the literal itself.
                    val at =
                        when {
                            host == "a.corp.example" -> 0
                            within("corp.example") -> 1
                            host == "corp.test" -> 2
                            else -> 3
                        }
                    bit(data, at, if (root.isEmpty()) 2 else ROOTS.indexOf(root), platformOnly)
                }
            } catch (_: IllegalArgumentException) {
                null
            }

        /** [exemption] lifts for this host and root, null where unknown, exactly if [data] says so for every value. */
        private fun lifts(
            exemption: CompiledExemption,
            data: ByteArray,
            host: Int?,
            root: Int?,
            platformOnly: Boolean,
        ) {
            val hosts = host?.let(::listOf) ?: HOSTS.indices
            val roots = root?.let(::listOf) ?: ROOTS.indices
            val every = hosts.all { h -> roots.all { r -> bit(data, h, r, platformOnly) } }
            val reason = PathReason.PLATFORM_ONLY.takeIf { platformOnly }
            val name = host?.let(HOSTS::get)
            val asked =
                if (root == null) {
                    ROOTS.map { context(name, it, placed = false, reason = reason) } +
                        context(name, null, reason = reason)
                } else {
                    listOf(context(name, ROOTS[root], reason = reason))
                }
            for (c in asked) check(exemption.isExempt(c) == every) { "${exemption.toJson()}: $c" }
        }
    }
}
