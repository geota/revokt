// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.Outcome
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.Conditions.P256_ISSUERS
import dev.revokt.engine.evaluate.Conditions.P256_LEAF
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.bytesHash
import dev.revokt.testing.FixtureCert
import okio.ByteString.Companion.toByteString
import org.junit.jupiter.api.Timeout
import java.security.cert.CertificateException
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Spec §4.1 "On Android": with a condition, a path the re-walk found lifts a hit only when the platform verifies the
 * same path for this host. The platform here answers for the presented chain with the path through the P-256 root, and
 * for another path with what each test gives it.
 */
@Timeout(60)
class ConditionPlatformPathTest : NoPathFixtures() {
    private val cw = ConditionWorld()
    private val a = cw.root("A", cw.p256())
    private val b = cw.root("B")
    private val c = cw.root("C")
    private val i = cw.ca("I", a)
    private val iB = cw.cross(i, b)
    private val iC = cw.cross(i, c)
    private val end = cw.leaf(i)
    private val first = listOf(end, i, a)
    private val other = listOf(end, iB, b)
    private val policy = RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)

    /** The paths the platform was asked about besides the presented chain, each with the host. */
    private val asked = ArrayList<Pair<String?, List<FixtureCert>>>()

    private fun same(path: List<ByteArray>): List<ByteArray?> = path

    private fun refuse(): Nothing = throw CertificateException("not for this host")

    private fun run(
        presented: List<FixtureCert> = listOf(end, i, iB),
        policy: RevoktPolicy = this.policy,
        host: String? = "h.test",
        snapshot: GenerationSnapshot = layers(),
        preload: List<FixtureCert> = emptyList(),
        chain: (String?) -> List<ByteArray?>? = { ders(first) },
        answer: (List<ByteArray>) -> List<ByteArray?>?,
    ): Run {
        asked.clear()
        val anchors = listOf(a, b, c)
        val known = (presented + anchors).associateBy { it.bytesHash }
        val f = cw.fixture(presented, anchors, preload)
        val paths =
            PlatformPaths { at, path ->
                if (path == null) {
                    chain(at)
                } else {
                    asked += at to path.map { known.getValue(it.toByteString().sha256()) }
                    answer(path)
                }
            }
        return Run(f.presented, policy, snapshot, host = host, origins = cw.origins(anchors)) {
            decideOver(f, stepFour = StepFour(host, paths))(it)
        }
    }

    private fun ders(path: List<FixtureCert>): List<ByteArray> = path.map { it.der }

    private fun reported(e: Evaluated): List<String> {
        val byHash = listOf(end, i, iB, iC, a, b, c).associateBy { it.bytesHash }
        return assertNotNull(e.decision).detail.reportedPathSha256s.map { byHash.getValue(it).label }
    }

    /** Beside the hit, a first path the platform did not name and has not accepted leaves the condition unanswered. */
    private fun assertHitStands(
        e: Evaluated,
        at: String,
        named: Boolean = true,
    ) {
        val rules =
            if (named) {
                setOf(
                    Rule.DISTRUST_CONDITION,
                )
            } else {
                setOf(Rule.DISTRUST_CONDITION, Rule.DISTRUST_CONDITION_UNCHECKED)
            }
        assertEquals(rules, assertIs<Verdict.Rejected>(e.verdict, at).firedRules, at)
        assertEquals(first.map { it.label }, reported(e), at)
        assertEquals(listOf(distrusted(a, isIssuer = true)), distrusted(e.verdict), at)
    }

    @Test
    fun `a path the platform verifies for this host lifts the hit`() {
        val e = run(answer = ::same).evaluate()
        assertIs<Verdict.Accepted>(e.verdict)
        assertEquals(other.map { it.label }, reported(e))
        assertEquals(ChainSource.MIXED, e.verdict.path.source)
        assertEquals(listOf<Pair<String?, List<FixtureCert>>>("h.test" to other), asked)
    }

    @Test
    fun `a path the platform refuses, or verifies by another path, leaves the hit`() {
        val answers =
            mapOf<String, (List<ByteArray>) -> List<ByteArray?>?>(
                "a throw" to { refuse() },
                "the first path" to { ders(first) },
                "no root" to { it.dropLast(1) },
                "one more certificate" to { it + a.der },
                "another issuer" to { listOf(it[0], i.der, it[2]) },
                "another root" to { it.dropLast(1) + c.der },
                "an unreadable root" to { it.dropLast(1) + byteArrayOf(0x30, 0) },
                "a null" to { it.dropLast(1) + null },
                "nothing" to { emptyList() },
                "no answer, though it named the first path" to { null },
            )
        for ((at, answer) in answers) {
            assertHitStands(run(answer = answer).evaluate(), at)
            assertEquals(1, asked.size, "$at: asked once, with no retry at no host")
        }
    }

    @Test
    fun `the platform's root may be another certificate of the same name and key`() {
        val again = cw.w.root("B again", "B", b.key)
        assertIs<Verdict.Accepted>(run { it.dropLast(1) + again.der }.evaluate().verdict)
        val otherKey = cw.w.root("B's name", "B")
        assertHitStands(run { it.dropLast(1) + otherKey.der }.evaluate(), "another key")
        val otherName = cw.w.root("B's key", "Not B", b.key)
        assertHitStands(run { it.dropLast(1) + otherName.der }.evaluate(), "another name")
    }

    @Test
    fun `one path is asked about, and the others found count for nothing but their hits`() {
        val e =
            run(
                presented = listOf(end, i, iB, iC),
            ) { if (it[1].contentEquals(iC.der)) it else refuse() }.evaluate()
        assertHitStands(e, "the second clean path would pass")
        assertEquals(listOf(other), asked.map { it.second })
        assertEquals(3, assertNotNull(e.decision).detail.pathsFound)
    }

    @Test
    fun `a delegate that names no path is not asked, and the path revokt built stands`() {
        val plain = run(chain = { null }) { null }.evaluate()
        assertIs<Verdict.Accepted>(plain.verdict)
        assertEquals(emptyList(), asked, "decision step 4 has answered")
        // With no host step 4 does not run, so only the question can tell.
        assertIs<Verdict.Accepted>(run(host = null) { null }.evaluate().verdict)
        assertEquals(1, asked.size)
    }

    @Test
    fun `with no host the platform is asked at no host`() {
        assertIs<Verdict.Accepted>(run(host = null, answer = ::same).evaluate().verdict)
        assertEquals(listOf<Pair<String?, List<FixtureCert>>>(null to other), asked)
        assertHitStands(run(host = null) { refuse() }.evaluate(), "no host", named = false)
    }

    @Test
    fun `where step 4 fails the first path is revokt's own, and the question still decides`() {
        assertHitStands(run(chain = { refuse() }) { refuse() }.evaluate(), "both refused", named = false)
        assertHitStands(run(chain = { refuse() }) { null }.evaluate(), "no answer after a throw", named = false)
        assertIs<Verdict.Accepted>(run(chain = { refuse() }, answer = ::same).evaluate().verdict)
    }

    @Test
    fun `past a path out of date a refused one does not count either`() {
        val expired = cw.expired { cw.cross(i, b) }
        val presented = listOf(end, expired, iC)
        val refused = run(presented, chain = { refuse() }) { refuse() }.evaluate()
        assertEquals(Rule.DISTRUST_CONDITION_UNCHECKED, assertIs<Verdict.Rejected>(refused.verdict).rejectingRule)
        assertEquals(listOf(listOf(end, iC, c)), asked.map { it.second })
        assertIs<Verdict.Accepted>(run(presented, chain = { refuse() }, answer = ::same).evaluate().verdict)
    }

    @Test
    fun `without a condition the platform is never asked, with one a OneCRL hit needs its word too`() {
        val listed = listed(i)
        assertIs<Verdict.Accepted>(
            run(policy = RevoktPolicy.DEFAULT, snapshot = listed) { refuse() }.evaluate().verdict,
        )
        assertEquals(emptyList(), asked)
        val e = run(policy = RevoktPolicy.DEFAULT.distrusting(P256_LEAF), snapshot = listed) { refuse() }.evaluate()
        assertEquals(setOf(Rule.ONECRL), assertIs<Verdict.Rejected>(e.verdict).firedRules)
        assertEquals(1, asked.size)
    }

    @Test
    fun `an anchor the platform trusts for another host alone does not lift the hit`() {
        for ((host, lifts) in listOf("own.test" to true, "h.test" to false)) {
            val r = run(host = host) { if (asked.last().first == "own.test") it else refuse() }
            if (lifts) assertIs<Verdict.Accepted>(r.evaluate().verdict) else assertHitStands(r.evaluate(), host)
        }
    }

    @Test
    fun `a path the platform did not accept never answers the condition, reported for its allowed hit or not`() {
        val expired = cw.expired { cw.cross(i, b) }
        val allowing = policy.newBuilder().rule(Rule.ONECRL, Outcome.ALLOW).build()
        for (answer in listOf<(List<ByteArray>) -> List<ByteArray?>?>({ refuse() }, { null })) {
            val r =
                run(listOf(end, expired, iC), allowing, snapshot = listed(iC), chain = { refuse() }, answer = answer)
            val e = r.evaluate(keepAnswers = true)
            assertEquals(listOf(end, iC, c).map { it.label }, reported(e))
            for (verdict in listOf(e.verdict, assertNotNull(e.shadow(allowing.form)))) {
                assertEquals(Rule.DISTRUST_CONDITION_UNCHECKED, assertIs<Verdict.Rejected>(verdict).rejectingRule)
                assertEquals(setOf(Rule.ONECRL, Rule.DISTRUST_CONDITION_UNCHECKED), verdict.firedRules)
            }
        }
    }

    @Test
    fun `past a distrusted path out of date an allowed hit on another does not hide DISTRUST_CONDITION`() {
        val expired = cw.expired { cw.cross(i, a) }
        val allowing = policy.newBuilder().rule(Rule.ONECRL, Outcome.ALLOW).build()
        val e =
            run(listOf(end, expired, iC), allowing, snapshot = listed(iC), chain = { refuse() }) { refuse() }
                .evaluate(keepAnswers = true)
        for (verdict in listOf(e.verdict, assertNotNull(e.shadow(allowing.form)))) {
            assertEquals(
                setOf(Rule.DISTRUST_CONDITION, Rule.ONECRL, Rule.DISTRUST_CONDITION_UNCHECKED),
                assertIs<Verdict.Rejected>(verdict).firedRules,
            )
        }
    }

    /**
     * Seeded chains of one CA under three roots and a preload certificate, some certificates out of date or listed, with
     * OneCRL allowed so that every way to the reported path is open: an accepted chain has a reported path in date with
     * nothing distrusted, and it is a path the platform named or accepted.
     */
    @Test
    fun `whatever path is reported, only one the platform named or accepted lets a chain pass`() {
        val x = cw.ca("X", cw.root("Not held"))
        val issuers = listOf(a, b, c, x)
        val live = issuers.map { cw.cross(i, it) }
        val old = issuers.map { cw.expired { cw.cross(i, it) } }
        val conditions = listOf(P256_ISSUERS, P256_LEAF)
        var passed = 0
        var refused = 0
        repeat(2_000) { seed ->
            val random = Random(seed)
            val crosses = (live + old).filter { random.nextInt(3) == 0 }.shuffled(random).ifEmpty { listOf(live[0]) }
            val hashes = (listOf(end) + crosses + issuers).associateBy { it.bytesHash }
            val named = crosses.firstOrNull { it in live && random.nextBoolean() && it != live[3] }
            val trusted = issuers.filter { random.nextBoolean() }.map { it.der.toByteString() }
            val policy =
                RevoktPolicy.DEFAULT
                    .distrusting(conditions.random(random))
                    .newBuilder()
                    .rule(Rule.ONECRL, Outcome.ALLOW)
                    .build()

            fun evaluated(
                policy: RevoktPolicy,
                snapshot: GenerationSnapshot,
            ) = run(
                listOf(end) + crosses,
                policy,
                snapshot = snapshot,
                preload = listOf(x),
                chain = { named?.let { ders(listOf(end, it, issuers[live.indexOf(it)])) } ?: refuse() },
            ) { if (it.last().toByteString() in trusted) it else refuse() }.evaluate(keepAnswers = true)

            fun path(e: Evaluated) = e.detail().reportedPathSha256s.map { hashes.getValue(it) }
            // Without a rule in force nothing moves the report from the first path.
            val first = path(evaluated(RevoktPolicy.DEFAULT, layers()))
            val listed = listed(*crosses.filter { random.nextInt(3) == 0 }.toTypedArray())
            val e = evaluated(policy, listed)
            val asks = asked.map { it.second }
            assertEquals(e.verdict.firedRules, assertNotNull(e.shadow(policy.form)).firedRules, "seed $seed")
            if (e.verdict is Verdict.Accepted) {
                val reported = path(e)
                val confirmed = reported in asks && reported.last().der.toByteString() in trusted
                assertTrue((named != null && reported == first) || confirmed, "seed $seed: $reported")
                assertTrue(reported.none { it in old }, "seed $seed: out of date")
                assertEquals(emptyList(), distrusted(e.verdict).filter { it.onReportedPath }, "seed $seed")
                passed++
            } else {
                refused++
            }
        }
        assertTrue(passed > 200 && refused > 200, "$passed passed, $refused refused")
    }

    @Test
    fun `a path to a preload certificate is not the one asked about`() {
        val x = cw.ca("X", cw.root("Not held"))
        val presented = listOf(end, i, cw.cross(i, x), iB)
        val leafOnly = RevoktPolicy.DEFAULT.distrusting(P256_LEAF)
        val e = run(presented, leafOnly, snapshot = listed(i), preload = listOf(x), answer = ::same).evaluate()
        assertIs<Verdict.Accepted>(e.verdict)
        assertEquals(listOf(other), asked.map { it.second })
    }

    @Test
    fun `a clean first path asks nothing`() {
        val e = run(chain = { ders(other) }) { refuse() }.evaluate()
        assertEquals(emptySet(), assertIs<Verdict.Accepted>(e.verdict).firedRules)
        assertEquals(emptyList(), asked)
    }

    @Test
    fun `the two policies share an answer, and each asks for itself`() {
        for (answer in listOf<(List<ByteArray>) -> List<ByteArray?>?>(::same, { refuse() })) {
            val both = run(answer = answer).evaluate(keepAnswers = true)
            assertEquals(both.verdict.firedRules, assertNotNull(both.shadow(policy.form)).firedRules)
            assertEquals(1, asked.size, "one path, one question")
            val shadowed = run(policy = RevoktPolicy.DEFAULT, answer = answer).evaluate(keepAnswers = true)
            assertIs<Verdict.Accepted>(shadowed.verdict)
            assertEquals(emptyList(), asked)
            assertEquals(both.verdict.firedRules, assertNotNull(shadowed.shadow(policy.form)).firedRules)
            assertEquals(1, asked.size)
        }
    }
}
