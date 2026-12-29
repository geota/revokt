// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.engine.policy.Answer
import dev.revokt.engine.policy.KeyFacts
import dev.revokt.engine.policy.LeafFacts
import dev.revokt.engine.policy.RootFacts
import okio.ByteString.Companion.decodeHex
import kotlin.random.Random
import kotlin.test.Test

/**
 * Spec §9.1 target "the distrust condition's compiled form" (§4.1): over any text [DistrustCondition.parse] either
 * throws [IllegalArgumentException] or gives a condition that some input matches and some input does not, whose
 * `toJson()` parses back to an equal condition with the same `toJson()`. Then the input's first bits are taken as the answers
 * of a condition over two key hashes: it is refused exactly when it distrusts nothing or everything, and otherwise its
 * table, made as small as it can be, answers as they do, for each unknown value too. The same bits are then the answers of a
 * condition over the RSA length, the leaf's times and the root's key, one bound each. With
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

    @Test
    fun `generated conditions over numbers, times and a root's key answer as every value tried, one by one`() {
        val random = Random(20_261_229)
        var compiled = 0
        repeat(1_500) { n ->
            // Fewer bytes than answers repeat, so that some facts drop out.
            val period = listOf(1, 2, 3, 5, 9, 27, 45)[n % 7]
            val pool = ByteArray(period) { random.nextInt().toByte() }
            if (values(ByteArray(45) { pool[it % period] })) compiled++
        }
        check(compiled > 1_000) { "only $compiled compiled" }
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
            values(data)
        }

        /** One value of each fact of the leaf in [values]' condition; [bits] is of an RSA key only. */
        private class Leaf(
            val key: KeyAlgorithm,
            val bits: Int,
            val notBefore: Long,
            val lifetime: Long,
        )

        /** The answer in [data] for the leaf [v] under a root with the key [root]: alike for all keys but RSA and P-256, and no length but an RSA key's. */
        private fun answer(
            data: ByteArray,
            v: Leaf,
            root: String,
            system: Boolean,
        ): Boolean {
            val key =
                if (v.key ==
                    KeyAlgorithm.RSA
                ) {
                    BITS.indexOf(v.bits)
                } else if (v.key == KeyAlgorithm.EC_P256) {
                    3
                } else {
                    4
                }
            var i = key
            i = i * TIMES.size + TIMES.indexOf(v.notBefore)
            i = i * LIVES.size + LIVES.indexOf(v.lifetime)
            i = i * ROOTS.size + ROOTS.indexOf(root)
            i = i * 2 + if (system) 1 else 0
            return data.getOrElse(i / 8) { 0 }.toInt() shr (i % 8) and 1 == 1
        }

        private fun values(data: ByteArray): Boolean {
            val literals =
                BOOLS +
                    mapOf(
                        "cert.key" to setOf("RSA"),
                        "cert.rsaBits" to setOf(2_048L),
                        "leaf.notBefore" to setOf(1_000L),
                        "leaf.lifetimeSeconds" to setOf(60L),
                        "root.spkiSha256" to setOf(ROOTS[0]),
                    )
            val condition =
                try {
                    DistrustCondition.compiled("fuzz", literals) {
                        val key = KeyAlgorithm.valueOf(it.getValue("cert.key") as String)
                        // The compiler asks about any value of a range; the middle of three stands for itself alone.
                        val bits = near(BITS.map(Int::toLong), it.getValue("cert.rsaBits")).toInt()
                        val time = near(TIMES, it.getValue("leaf.notBefore"))
                        val life = near(LIVES, it.getValue("leaf.lifetimeSeconds"))
                        val root = (it.getValue("root.spkiSha256") as String).ifEmpty { ROOTS[1] }
                        answer(data, Leaf(key, bits, time, life), root, it.getValue("root.isSystem") as Boolean) &&
                            it.getValue("cert.isIssuer") == false
                    }
                } catch (_: IllegalArgumentException) {
                    return false
                }
            check(condition)
            // For each set of unknown facts, one value of each of the others, chosen by the input.
            for (unknown in 0 until (1 shl UNKNOWN_FACTS)) {
                val pick = data.getOrElse(unknown % 45) { 0 }.toInt() and 0xff
                compare(data, condition, unknown, pick)
            }
            return true
        }

        private fun compare(
            data: ByteArray,
            condition: DistrustCondition,
            unknown: Int,
            pick: Int,
        ) {
            fun <T> tried(
                fact: Int,
                all: List<T>,
            ): List<T> = if (unknown shr fact and 1 == 1) all else listOf(all[(pick shr fact) % all.size])
            val keys = tried(0, KeyAlgorithm.entries)
            val bits = if (keys.size > 1) BITS else tried(1, BITS)
            val times = tried(2, TIMES)
            val lives = if (times.size > 1) LIVES else tried(3, LIVES)
            val roots = tried(4, ROOTS)
            val systems = tried(5, listOf(false, true))
            val leaf = LeafFacts(one(times)?.times(1_000), one(lives)?.let { (times[0] + it) * 1_000 })
            val key = KeyFacts(one(keys), null) { one(bits) }
            val root = RootFacts(one(systems), one(roots)?.decodeHex())
            val read = condition.distrusts(key, isIssuer = false, leaf, root)

            val curves = if (one(keys) == KeyAlgorithm.EC_UNNAMED) CURVES else keys
            val leaves =
                curves.flatMap { k ->
                    bits.flatMap { b -> times.flatMap { t -> lives.map { Leaf(k, b, t, it) } } }
                }

            fun under(
                rootKey: String,
                shipped: Boolean,
            ): Set<Boolean> = leaves.map { answer(data, it, rootKey, shipped) }.toSet()
            val expected = summary(roots.flatMap { r -> systems.flatMap { under(r, it) } }.toSet())
            check(read == expected) { "unknown $unknown, pick $pick: $read, not $expected" }
            val always = ROOTS.all { r -> listOf(false, true).all { true in under(r, it) } }
            check(condition.distrustsUnderEveryRoot(key, leaf) == always) { "unknown $unknown, pick $pick: every root" }
        }

        private fun summary(answers: Set<Boolean>): Answer =
            when (answers) {
                setOf(false) -> Answer.NONE
                setOf(true) -> Answer.ALL
                else -> Answer.SOME
            }

        private fun <T> one(values: List<T>): T? = values.singleOrNull()

        /** The one of three [values] in the same range as [value], cut at the middle one and right after it. */
        private fun near(
            values: List<Long>,
            value: Any,
        ): Long = values[1 + (value as Long).compareTo(values[1])]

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

        /** Every value tried, by the rule: any curve for one that is not named, any value for null. */
        private fun expected(
            data: ByteArray,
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

        private fun table(data: ByteArray) {
            val condition =
                try {
                    compiledCondition(HASHES.filterNotNull().toSet()) { key, hash, issuer, system ->
                        bit(data, key, hash, issuer to system)
                    }
                } catch (_: IllegalArgumentException) {
                    null
                }
            val known =
                KeyAlgorithm.entries.flatMap { k ->
                    HASHES.flatMap { h -> FLAGS.map { (i, s) -> expected(data, k, listOf(h), i, s) } }
                }
            val refused = known.none { it != Answer.NONE } || known.none { it == Answer.NONE }
            check((condition == null) == refused) { "refused: ${condition == null}" }
            if (condition == null) return
            for (key in KeyAlgorithm.entries + null) {
                for ((issuer, system) in FLAGS + listOf(true to null, false to null)) {
                    for (hash in HASHES) {
                        val read = condition.distrusts(key, (hash ?: OTHER).decodeHex(), issuer, system)
                        check(
                            read == expected(data, key, listOf(hash), issuer, system),
                        ) { "$key $hash $issuer $system" }
                    }
                    val any = condition.distrusts(key, null, issuer, system)
                    check(any == expected(data, key, HASHES, issuer, system)) { "$key, any hash, $issuer $system" }
                }
            }
            check(condition)
        }

        private val FLAGS: List<Pair<Boolean, Boolean>> =
            listOf(false, true).flatMap { a -> listOf(false, true).map { a to it } }
        private val HASHES = listOf("0a".repeat(32), "b1".repeat(32), null)
        private val OTHER = "ff".repeat(32)
        private const val UNKNOWN_FACTS = 6
        private val BITS = listOf(2_047, 2_048, 2_049)
        private val TIMES = listOf(999L, 1_000L, 1_001L)
        private val LIVES = listOf(59L, 60L, 61L)
        private val ROOTS = listOf("0a".repeat(32), "ff".repeat(32))
    }
}
