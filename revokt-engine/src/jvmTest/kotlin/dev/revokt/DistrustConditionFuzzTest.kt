// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.engine.policy.Answer
import okio.ByteString.Companion.decodeHex
import kotlin.random.Random
import kotlin.test.Test

/**
 * Spec §9.1 target "the distrust condition's compiled form" (§4.1): over any text [DistrustCondition.parse] either
 * throws [IllegalArgumentException] or gives a condition that some input matches and some input does not, whose
 * `toJson()` parses back to an equal condition with the same `toJson()`. Then the input's first bits are taken as the answers
 * of a condition over two key hashes: it is refused exactly when it distrusts nothing or everything, and otherwise its
 * table, made as small as it can be, answers as they do, for each unknown value too. With
 * `JAZZER_FUZZ` unset JUnit replays `DistrustConditionFuzzTestInputs/`; the nightly job runs it with `-max_len=16385`, the
 * 16 KiB cap + 1.
 */
@OptIn(RevoktInternalApi::class)
class DistrustConditionFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun parse(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    /** Tables of random answers, and of answers with a pattern, so that groups join and facts drop out. */
    @Test
    fun `generated conditions answer as every value tried, one by one, for each set of unknown ones`() {
        val random = Random(20_261_228)
        repeat(4_000) { n ->
            val pool = ByteArray(1 + n % 4) { random.nextInt().toByte() }
            table(ByteArray(17) { if (n % 5 == 0) random.nextInt().toByte() else pool[random.nextInt(pool.size)] })
        }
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
            val known = KeyAlgorithm.entries.flatMap { k -> FLAGS.map { (i, s) -> condition.distrusts(k, null, i, s) } }
            check(
                known.any { it != Answer.NONE } && known.any { it != Answer.ALL },
            ) { "distrusts nothing or everything" }
            val json = condition.toJson()
            val again = DistrustCondition.parse(json)
            check(again == condition && again.toJson() == json) { "the round trip differs" }
        }

        /** The answer in [data] for one value of each fact. */
        private fun bit(
            data: ByteArray,
            key: KeyAlgorithm,
            hash: String?,
            flags: Pair<Boolean, Boolean>,
        ): Boolean {
            val i = (key.ordinal * FLAGS.size + FLAGS.indexOf(flags)) * HASHES.size + HASHES.indexOf(hash)
            return data.getOrElse(i / 8) { 0 }.toInt() shr (i % 8) and 1 == 1
        }

        private fun table(data: ByteArray) {
            /** Every value tried, by the rule: any curve for one that is not named, any value for null. */
            fun expected(
                key: KeyAlgorithm?,
                hashes: List<String?>,
                issuer: Boolean,
                system: Boolean?,
            ): Answer {
                val keys =
                    when (key) {
                        null -> KeyAlgorithm.entries
                        KeyAlgorithm.EC_UNNAMED -> CURVES
                        else -> listOf(key)
                    }
                val answers =
                    keys.flatMap { k ->
                        hashes.flatMap { h ->
                            FLAGS
                                .filter { it.first == issuer && (system == null || it.second == system) }
                                .map { bit(data, k, h, it) }
                        }
                    }
                return if (true !in answers) {
                    Answer.NONE
                } else if (false in answers) {
                    Answer.SOME
                } else {
                    Answer.ALL
                }
            }
            val condition =
                try {
                    DistrustCondition.compiled("fuzz", HASHES.filterNotNull().toSet()) { key, hash, issuer, system ->
                        bit(data, key, hash, issuer to system)
                    }
                } catch (_: IllegalArgumentException) {
                    null
                }
            val known =
                KeyAlgorithm.entries.flatMap { k ->
                    HASHES.flatMap { h -> FLAGS.map { (i, s) -> expected(k, listOf(h), i, s) } }
                }
            val refused = known.none { it != Answer.NONE } || known.none { it == Answer.NONE }
            check((condition == null) == refused) { "refused: ${condition == null}" }
            if (condition == null) return
            for (key in KeyAlgorithm.entries + null) {
                for ((issuer, system) in FLAGS + listOf(true to null, false to null)) {
                    for (hash in HASHES) {
                        val read = condition.distrusts(key, (hash ?: OTHER).decodeHex(), issuer, system)
                        check(read == expected(key, listOf(hash), issuer, system)) { "$key $hash $issuer $system" }
                    }
                    val any = condition.distrusts(key, null, issuer, system)
                    check(any == expected(key, HASHES, issuer, system)) { "$key, any hash, $issuer $system" }
                }
            }
            check(condition)
        }

        private val FLAGS: List<Pair<Boolean, Boolean>> =
            listOf(false, true).flatMap { a -> listOf(false, true).map { a to it } }
        private val HASHES = listOf("0a".repeat(32), "b1".repeat(32), null)
        private val OTHER = "ff".repeat(32)
    }
}
