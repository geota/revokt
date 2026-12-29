// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import dev.revokt.CtUnjudged
import dev.revokt.VerifyResult
import dev.revokt.engine.ct.SctFixtures.Log
import dev.revokt.engine.ct.SctFixtures.NOW
import dev.revokt.engine.ct.SctFixtures.Scripted
import dev.revokt.engine.ct.SctFixtures.Sig
import dev.revokt.engine.ct.SctFixtures.leaf
import dev.revokt.engine.ct.SctFixtures.onPath
import dev.revokt.engine.ct.SctFixtures.sct
import dev.revokt.engine.ct.SctFixtures.sha256
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.walker.SignatureMemo
import dev.revokt.engine.walker.lruMap
import okio.ByteString
import org.junit.jupiter.api.Timeout
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §5.7, stated a second time over what was put into each SCT ([Made]) rather than over its bytes, and compared with
 * [CtEvidence] on generated leaves, paths and TLS lists.
 */
@Timeout(60)
class SctJudgeOracleTest {
    /** One SCT as it was made. Two with equal fields have equal bytes. */
    private data class Made(
        val log: Log,
        val sig: Sig,
        val nonce: Int,
        val decodes: Boolean,
        val late: Boolean,
        val leafIndex: Boolean,
        val ecdsaSha256: Boolean,
    ) {
        fun bytes() =
            sct(
                log,
                sig,
                nonce,
                timestamp = if (late) NOW + 1 else NOW,
                leafIndex = leafIndex,
                algorithms = if (ecdsaSha256) TestDer.bytes(4, 3) else TestDer.bytes(4, 1),
                version = if (decodes) 0 else 1,
            )
    }

    private enum class Parent { READ, UNREADABLE, NONE }

    private data class Case(
        val embedded: List<Made>,
        val tls: List<Made>,
        val parent: Parent,
        val days: Int,
    )

    /** The logs that count for sure, those that might, and why the latter only might. */
    private class Told(
        val good: Set<Log>,
        val open: Set<Log>,
        val reasons: Set<CtUnjudged>,
    )

    private fun tell(
        list: List<Made>,
        parent: Parent?,
    ): Told {
        // Lines 1 to 6 without the unjudged keys: what no answer could make count.
        val candidates =
            list.distinct().filter {
                it.decodes && it.log.listed && !it.late && (it.leafIndex || !it.log.tiled) && parent != Parent.NONE
            }
        val (keyed, odd) = candidates.partition { it.log.p256 }
        val named = keyed.filter { it.ecdsaSha256 }
        val unread = parent == Parent.UNREADABLE
        val checked = if (unread) emptyList() else named.take(32)
        val beyond = if (unread) emptyList() else named.drop(32)
        val failed = checked.filter { it.sig == Sig.UNSUPPORTED || it.sig == Sig.THROWS }
        val open = odd + beyond + failed + if (unread) named else emptyList()
        return Told(
            checked.filter { it.sig == Sig.VERIFIED }.map { it.log }.toSet(),
            open.map { it.log }.toSet(),
            setOfNotNull(
                CtUnjudged.LOG_KEY.takeIf { odd.isNotEmpty() },
                CtUnjudged.ISSUER.takeIf { unread && named.isNotEmpty() },
                CtUnjudged.BUDGET.takeIf { beyond.isNotEmpty() },
                CtUnjudged.VERIFIER.takeIf { failed.isNotEmpty() },
            ),
        )
    }

    /** Whether [logs] hold two of different operators and, for [needed] of 3, a third beside them. */
    private fun enough(
        logs: Set<Log>,
        needed: Int,
    ) = logs.any { a -> logs.any { b -> a.operator != b.operator && (needed == 2 || logs.any { it != a && it != b }) } }

    private fun meets(
        embedded: Set<Log>,
        tls: Set<Log>,
        days: Int,
    ) = enough(tls, 2) || enough(embedded, if (days > 180) 3 else 2)

    private fun Random.made(clean: Boolean): Made {
        val log = Log.entries.random(this)
        return Made(
            log,
            if (nextInt(3) > 0) Sig.VERIFIED else Sig.entries.random(this),
            nextInt(if (clean) 3 else 400),
            decodes = nextInt(12) > 0,
            late = nextInt(12) == 0,
            leafIndex = nextInt(12) > 0,
            ecdsaSha256 = nextInt(12) > 0,
        )
    }

    private fun Random.list(): List<Made> {
        val long = nextInt(5) == 0
        val scts = List(if (long) 30 + nextInt(40) else nextInt(6)) { made(clean = !long) }
        // Often nothing but signatures that fail before the last two, as an attacker would have it.
        return if (long && nextBoolean()) {
            scts.dropLast(2).map { it.copy(sig = Sig.INVALID) } + scts.takeLast(2)
        } else {
            scts
        }
    }

    private fun Random.case() =
        Case(
            list(),
            list(),
            if (nextInt(4) >
                0
            ) {
                Parent.READ
            } else {
                Parent.entries.random(this)
            },
            listOf(90, 398).random(this),
        )

    private fun judged(
        case: Case,
        budget: Int = SctJudge.SIGNATURE_CHECKS,
        memo: SignatureMemo? = null,
    ): CtEvidence {
        val path =
            when (case.parent) {
                Parent.READ -> listOf(onPath("leaf"), onPath("issuer"))
                Parent.UNREADABLE -> listOf(onPath("leaf"), null)
                Parent.NONE -> listOf(onPath("leaf"))
            }
        val embedded = case.embedded.ifEmpty { null }?.map { it.bytes() }
        val tls = case.tls.ifEmpty { null }?.let { TestSct.list(*it.map(Made::bytes).toTypedArray()) }
        val leaf = leaf(embedded, case.days)
        val judge = SctJudge(SctFixtures.list, NOW, SctSignatures(Scripted(), leaf.sha256(), memo), budget)
        return CtEvidence.of(leaf, path, tls, judge)
    }

    @Test
    fun `the evaluator and the rule stated a second time agree on generated SCTs`() {
        val random = Random(20261228)
        val seen = HashMap<Any, Int>()
        repeat(CASES) {
            val case = random.case()
            val embedded = tell(case.embedded, case.parent)
            val tls = tell(case.tls, parent = null)
            val met = meets(embedded.good, tls.good, case.days)
            val could = meets(embedded.good + embedded.open, tls.good + tls.open, case.days)
            val reasons = embedded.reasons + tls.reasons
            val evidence = judged(case)
            assertEquals(
                Triple(met, could, reasons),
                Triple(evidence.met, evidence.couldMeet, evidence.unjudged),
                "$case",
            )
            seen.merge(met to could, 1, Int::plus)
            reasons.forEach { seen.merge(it, 1, Int::plus) }
        }
        // Met, not known and not met, and each reason, all often enough to mean something.
        val expected = listOf(true to true, false to true, false to false) + CtUnjudged.entries
        assertTrue(expected.all { (seen[it] ?: 0) > CASES / 100 }, "$seen")
    }

    @Test
    fun `what earlier evaluations verified changes no answer`() {
        val random = Random(2028)
        val lru: SignatureMemo = lruMap(500)
        var last: Pair<ByteString, ByteString>? = null
        val memo =
            object : SignatureMemo by lru {
                override fun put(
                    key: Pair<ByteString, ByteString>,
                    value: VerifyResult,
                ) {
                    last = key
                    lru.put(key, value)
                }
            }
        val oldest = ByteString.EMPTY to ByteString.EMPTY
        memo.put(oldest, VerifyResult.VERIFIED)
        repeat(CASES / 4) {
            val case = random.case()
            val budget = if (random.nextBoolean()) SctJudge.SIGNATURE_CHECKS else random.nextInt(4)
            val alone = judged(case, budget)
            // Twice: the second finds what the first left.
            for (evidence in List(2) { judged(case, budget, memo) }) {
                assertEquals(
                    listOf(alone.met, alone.couldMeet, alone.unjudged, alone.failures.map { it.error }),
                    listOf(evidence.met, evidence.couldMeet, evidence.unjudged, evidence.failures.map { it.error }),
                    "$case",
                )
            }
        }
        assertEquals(500, memo.size)
        assertNull(memo[oldest], "evicted")
        assertEquals(VerifyResult.VERIFIED, memo[checkNotNull(last)], "and the newest kept")
    }

    @Test
    fun `a budget never turns SCTs that meet the policy into SCTs that do not`() {
        val random = Random(1228)
        var hidden = 0
        repeat(CASES / 4) {
            val case = random.case()
            val unbounded = judged(case, budget = Int.MAX_VALUE)
            val bounded = judged(case, budget = random.nextInt(4))
            if (unbounded.met) assertTrue(bounded.couldMeet, "$case")
            if (bounded.met) assertTrue(unbounded.met, "$case")
            if (unbounded.met && !bounded.met) hidden++
        }
        assertTrue(hidden > 100, "$hidden cases where the budget hid an answer")
    }

    private companion object {
        const val CASES = 100_000
    }
}
