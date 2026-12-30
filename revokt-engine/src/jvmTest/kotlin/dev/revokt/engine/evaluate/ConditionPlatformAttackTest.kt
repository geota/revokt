// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.AnchorSnapshot
import dev.revokt.Dataset
import dev.revokt.DistrustCondition
import dev.revokt.Exemption
import dev.revokt.Outcome
import dev.revokt.PathBuilderFallback
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.Conditions.P256_ANYWHERE
import dev.revokt.engine.evaluate.Conditions.P256_ISSUERS
import dev.revokt.engine.evaluate.Conditions.P256_LEAF
import dev.revokt.engine.evaluate.Conditions.P256_LEAF_SYSTEM
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.lruMap
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.SplitMix64
import dev.revokt.testing.SymOids
import dev.revokt.testing.SymVerifier
import org.junit.jupiter.api.Timeout
import java.security.cert.CertificateException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Spec §4.1 "On Android" against a server that chooses what the walker sees: under a condition, with a platform that names
 * its paths, only a path the platform verified for this host answers the condition, whatever route it came by.
 */
@Timeout(120)
class ConditionPlatformAttackTest : NoPathFixtures() {
    private val cw = ConditionWorld()
    private val a = cw.root("A", cw.p256())
    private val b = cw.root("B")
    private val i = cw.ca("I", a)
    private val iB = cw.cross(i, b)
    private val end = cw.leaf(i)
    private val policy = RevoktPolicy.DEFAULT.distrusting(P256_ISSUERS)

    private var asked = 0

    private fun refuse(): Nothing = throw CertificateException("not for this host")

    /** [presented] where the platform answers for it with [chain] and for any other path with [answer]. */
    private fun run(
        presented: List<FixtureCert>,
        host: String? = "h.test",
        policy: RevoktPolicy = this.policy,
        preload: List<FixtureCert> = emptyList(),
        fallback: PathBuilderFallback? = null,
        chain: () -> List<ByteArray?>?,
        answer: (List<ByteArray>) -> List<ByteArray?>?,
    ): Run {
        asked = 0
        val f = cw.fixture(presented, listOf(a, b), preload)
        val paths = PlatformPaths { _, path -> if (path == null) chain() else answer(path.also { asked++ }) }
        return Run(f.presented, policy, layers(), host = host, origins = cw.origins(listOf(a, b))) { now ->
            val verifier = SymVerifier(f.ok, f.unsupported)
            val context =
                DecideContext(
                    verifier,
                    verifier.unsupportedOids(),
                    lruMap(RevoktLimits.CROSS_CALL_MEMO_ENTRIES),
                    fallback,
                    now,
                    platformOnly = true,
                    stepFour = StepFour(host, paths),
                )
            decide(f.presented, f.index(), WalkerHarness.snapshot(f.snapshot), context)
        }
    }

    /** That a refusal leaves the condition unanswered, in the shadow too, and an acceptance answers it. */
    private fun assertDecides(
        name: String,
        run: (answer: (List<ByteArray>) -> List<ByteArray?>?) -> Run,
    ) {
        val refused = run { refuse() }.evaluate(keepAnswers = true)
        for (v in listOf(refused.verdict, assertNotNull(refused.shadow(policy.form)))) {
            assertEquals(setOf(Rule.DISTRUST_CONDITION_UNCHECKED), assertIs<Verdict.Rejected>(v, name).firedRules, name)
        }
        assertEquals(1, asked, "$name: one question")
        assertEquals(emptySet(), assertIs<Verdict.Accepted>(run { it }.evaluate().verdict, name).firedRules, name)
    }

    @Test
    fun `a platform path that is not strict DER does not let the walk's replacement answer unasked`() {
        val looseI = cw.w.withOuterAlgorithm(i, LOOSE)
        assertDecides("not strict DER") { answer ->
            run(listOf(end, looseI, iB), chain = { listOf(end.der, looseI.der, a.der) }, answer = answer)
        }
    }

    @Test
    fun `a first path revokt built is put to the platform where step 4 failed or had no host`() {
        assertDecides("step 4 failed") { run(listOf(end, iB), chain = { refuse() }, answer = it) }
        assertDecides("no host") { run(listOf(end, iB), host = null, chain = { error("not called") }, answer = it) }
    }

    @Test
    fun `a leaf that is an anchor, a PKIX fallback path and a preload path are put to it too`() {
        assertDecides("the leaf is an anchor") { run(listOf(b), chain = { refuse() }, answer = it) }
        val built =
            object : PathBuilderFallback {
                override fun build(
                    chainDer: List<ByteArray>,
                    anchors: AnchorSnapshot,
                    nowMillis: Long,
                ): List<ByteArray> = listOf(end.der, iB.der, b.der)
            }
        assertDecides("fallback") { run(listOf(end), fallback = built, chain = { refuse() }, answer = it) }
        val x = cw.ca("X", cw.root("Not held"))
        val toPreload = cw.cross(i, x)
        val leafOnly = RevoktPolicy.DEFAULT.distrusting(P256_LEAF)
        val v =
            run(listOf(end, toPreload), policy = leafOnly, preload = listOf(x), chain = { refuse() }) {
                // The platform's path goes on to a root.
                it + b.der
            }.evaluate().verdict
        assertEquals(setOf(Rule.DISTRUST_CONDITION_UNCHECKED), assertIs<Verdict.Rejected>(v).firedRules)
    }

    @Test
    fun `an exempt anchor on a path the platform refuses lifts DISTRUST_CONDITION alone`() {
        val exempting =
            policy
                .newBuilder()
                .exempt(Rule.DISTRUST_CONDITION, Exemption.anchorCertIn(listOf(a.bytesHash.toByteArray())))
                .build()
        val v = run(listOf(end, i), policy = exempting, chain = { refuse() }) { refuse() }.evaluate().verdict
        assertEquals(
            setOf(Rule.DISTRUST_CONDITION, Rule.DISTRUST_CONDITION_UNCHECKED),
            assertIs<Verdict.Rejected>(v).firedRules,
        )
        assertEquals(Rule.DISTRUST_CONDITION_UNCHECKED, v.rejectingRule)
        assertIs<Verdict.Accepted>(
            run(listOf(end, i), policy = exempting, chain = { refuse() }) { it }.evaluate().verdict,
        )
    }

    /** The verdict where the platform's path is [path] and the snapshot holds [anchors], of which [added] are not shipped. */
    private fun named(
        path: List<FixtureCert>,
        condition: DistrustCondition,
        anchors: List<FixtureCert>,
        added: List<FixtureCert> = emptyList(),
    ): Verdict {
        val f = cw.fixture(path, anchors)
        val policy = RevoktPolicy.DEFAULT.distrusting(condition)
        val step = StepFour("h.test", PlatformPaths { _, _ -> path.map { it.der } })
        return Run(f.presented, policy, layers(), host = "h.test", origins = cw.origins(anchors, added)) {
            decideOver(f, stepFour = step)(it)
        }.evaluate().verdict
    }

    @Test
    fun `a platform path that ends at no shipped root and no anchor of the snapshot is under an unknown root`() {
        val rejected = setOf(Rule.DISTRUST_CONDITION)
        val p = cw.ca("P", b, cw.p256())
        val leaf = cw.leaf(p)
        assertEquals(rejected, named(listOf(leaf, p, b), P256_ISSUERS, listOf(b)).firedRules)
        val open = rejected + Rule.DISTRUST_CONDITION_UNCHECKED
        assertEquals(open, named(listOf(leaf, p), P256_ISSUERS, listOf(b)).firedRules, "without its root")
        assertEquals(rejected, named(listOf(leaf, p, b), P256_ISSUERS, listOf(a)).firedRules, "not in the snapshot")
        assertIs<Verdict.Accepted>(named(listOf(leaf, p, b), P256_ISSUERS, listOf(a, b), added = listOf(b)))
        val namesake = cw.root("A", cw.p256())
        val other = cw.leaf(namesake)
        assertEquals(
            rejected,
            named(listOf(other, namesake), P256_ISSUERS, listOf(a)).firedRules,
            "its name, another key",
        )
        val name = cw.w.name("mtc")
        val key = cw.p256()
        val authority = cw.w.cert("MTC CA", name, name, key, extensions = listOf(MTC_CA))
        val mtc = cw.w.cert("MTC", cw.w.name("leaf.example"), name, cw.w.leafKey(), sigOid = MTC_PROOF)
        for (anchors in listOf(listOf(b, authority), listOf(b))) {
            val v = named(listOf(mtc, authority), P256_ISSUERS, anchors)
            val fired = if (authority in anchors) rejected else open
            assertEquals(fired + Rule.MTC_UNCHECKED, v.firedRules, "an MTC authority")
        }
    }

    @Test
    fun `a platform path without its root is unchecked where the missing one could be distrusted`() {
        // The root left out is A, on a key the condition distrusts.
        val path = listOf(end, i)
        for (condition in listOf(P256_ISSUERS, P256_ANYWHERE, Conditions.blocking(a))) {
            for (anchors in listOf(listOf(b), listOf(a, b))) {
                val v = named(path, condition, anchors)
                // With A in the snapshot the walk finds the path that has it, and this platform accepts no other path.
                assertEquals(
                    setOf(Rule.DISTRUST_CONDITION_UNCHECKED),
                    assertIs<Verdict.Rejected>(v).firedRules,
                    "$condition",
                )
            }
        }
        for (condition in listOf(P256_LEAF, P256_LEAF_SYSTEM)) {
            assertEquals(
                emptySet(),
                assertIs<Verdict.Accepted>(named(path, condition, listOf(b))).firedRules,
                "$condition",
            )
        }
    }

    @Test
    fun `a certificate with a shipped root's name and key is not known to be the root where the snapshot lacks it`() {
        // `!cert.isIssuer && !root.isSystem`: the platform's path ends at a cross-signed certificate of the shipped A.
        val added =
            DistrustCondition.parse(
                """{"conditionFormat":1,"facts":1,"expression":"added","axes":{"cert.isIssuer":[false,true],""" +
                    """"root.isSystem":[false,true]},"distrusts":"8"}""",
            )
        val cross = cw.cross(a, b)
        val path = listOf(end, i, cross)

        fun verdict(vararg anchors: FixtureCert): Verdict {
            val f = cw.fixture(path, anchors.toList())
            val step =
                StepFour(
                    "h.test",
                    PlatformPaths { _, asked ->
                        if (asked ==
                            null
                        ) {
                            path.map { it.der }
                        } else {
                            refuse()
                        }
                    },
                )
            val policy = RevoktPolicy.DEFAULT.distrusting(added)
            return Run(f.presented, policy, layers(), host = "h.test", origins = cw.origins(listOf(a, b))) {
                decideOver(f, stepFour = step)(it)
            }.evaluate().verdict
        }
        assertEquals(emptySet(), assertIs<Verdict.Accepted>(verdict(a, b)).firedRules, "an anchor of the snapshot")
        val open = verdict(b)
        assertEquals(setOf(Rule.DISTRUST_CONDITION), assertIs<Verdict.Rejected>(open).firedRules)
        assertEquals(listOf(true), distrusted(open).map { it.restedOnUnknown })
    }

    @Test
    fun `a path to a root the snapshot holds takes the place of one without its root, once the platform verifies it`() {
        val shown = { listOf(end.der, iB.der) }
        val v = run(listOf(end, iB), chain = shown) { it }.evaluate(keepAnswers = true)
        assertEquals(1, asked)
        assertEquals(emptySet(), assertIs<Verdict.Accepted>(v.verdict).firedRules)
        assertEquals(listOf(end, iB, b).map { it.bytesHash }, v.detail().reportedPathSha256s)
        val refused = run(listOf(end, iB), chain = shown) { refuse() }.evaluate().verdict
        assertEquals(setOf(Rule.DISTRUST_CONDITION_UNCHECKED), assertIs<Verdict.Rejected>(refused).firedRules)
        // Without a condition nothing is asked.
        val plain = run(listOf(end, iB), policy = RevoktPolicy.DEFAULT, chain = shown) { refuse() }.evaluate().verdict
        assertIs<Verdict.Accepted>(plain)
        assertEquals(0, asked)
    }

    private class Node(
        val cert: FixtureCert,
        val name: Int,
        val issuer: Int,
        val p256: Boolean,
        val inDate: Boolean,
    )

    private enum class Mode { HOST, NO_HOST, FAILS }

    /** Three roots, some for other hosts alone, and one to three certificates of each of three CAs below them. */
    private inner class World(
        seed: Long,
        private val mode: Mode,
        loose: Boolean,
    ) {
        private val rng = SplitMix64(seed)
        private val cw = ConditionWorld()
        private val p256 = List(NAMES) { chance(3) }
        private val keys = p256.map { if (it) cw.p256() else cw.w.key() }
        private val roots = List(ROOTS) { Node(cw.w.root("R$it", "Root $it", keys[it]), it, it, p256[it], true) }
        private val issuers =
            (ROOTS until NAMES).flatMap { n -> List(rng.nextInt(1, 4)) { issuer(n, rng.nextInt(n), loose) } }
        private val leafP256 = chance(3)
        private val leafIssuer = rng.nextInt(ROOTS, NAMES)
        private val leaf =
            issuers.first { it.name == leafIssuer }.cert.let { if (leafP256) cw.p256Leaf(it) else cw.leaf(it) }
        private val added = roots.filter { chance(2) }
        private val hostRoots = roots.filter { !chance(3) }
        private val presented = rng.shuffled(issuers)
        private val listed = issuers.filter { chance(4) }
        private val dataset = listOf(Dataset.ONECRL, Dataset.CRLSET, Dataset.DENYLIST)[rng.nextInt(3)]

        /** The paths the platform verifies for this host. */
        val valid: List<List<Node>> = above(leafIssuer)
        private val platformPath = valid.ifEmpty { null }?.let { it[rng.nextInt(it.size)] }

        private fun chance(n: Int) = rng.nextInt(n) == 0

        private fun name(n: Int) = cw.w.name(if (n < ROOTS) "Root $n" else "Issuer $n")

        private fun issuer(
            n: Int,
            parent: Int,
            loose: Boolean,
        ): Node {
            val inDate = !chance(4)
            val make = { cw.w.cert("I$n<$parent", name(n), name(parent), keys[n], keys[parent]) }
            val strict = if (inDate) make() else cw.expired(make)
            val cert = if (loose && chance(3)) cw.w.withOuterAlgorithm(strict, LOOSE) else strict
            return Node(cert, n, parent, p256[n], inDate)
        }

        private fun above(name: Int): List<List<Node>> =
            if (name < ROOTS) {
                hostRoots.filter { it.name == name }.map { listOf(it) }
            } else {
                presented.filter { it.name == name && it.inDate }.flatMap { c ->
                    above(c.issuer).map { listOf(c) + it }
                }
            }

        private fun ders(path: List<Node>) = listOf(leaf.der) + path.map { it.cert.der }

        fun distrusts(
            condition: DistrustCondition,
            path: List<Node>,
        ): Boolean {
            val system = path.last() !in added
            return when (condition) {
                P256_ISSUERS -> system && path.any { it.p256 }
                P256_ANYWHERE -> leafP256 || path.any { it.p256 }
                P256_LEAF -> leafP256
                else -> leafP256 && system
            }
        }

        fun evaluate(policy: RevoktPolicy): Evaluated {
            val f = cw.fixture(listOf(leaf) + presented.map { it.cert }, roots.map { it.cert })
            val paths =
                PlatformPaths { _, path ->
                    when {
                        path == null -> if (mode == Mode.FAILS) refuse() else ders(assertNotNull(platformPath))
                        valid.any { v -> ders(v).map { it.toList() } == path.map { it.toList() } } -> path
                        else -> refuse()
                    }
                }
            return Run(
                f.presented,
                policy,
                layers(dataset to listing(*listed.map { it.cert }.toTypedArray())),
                host = if (mode == Mode.NO_HOST) null else "h.test",
                origins = cw.origins(roots.map { it.cert }, added.map { it.cert }),
            ) {
                decideOver(f, stepFour = StepFour(if (mode == Mode.NO_HOST) null else "h.test", paths))(it)
            }.evaluate(keepAnswers = true)
        }

        fun reported(e: Evaluated): List<Node> {
            val all = (roots + issuers).associateBy { it.cert.bytesHash }
            return e
                .detail()
                .reportedPathSha256s
                .drop(1)
                .map { all.getValue(it) }
        }
    }

    @Test
    fun `an accepted chain has a path the platform verifies for this host and the condition spares`() {
        var accepted = 0
        for (loose in listOf(false, true)) {
            for (mode in Mode.entries) {
                for (seed in 1L..600L) accepted += accepted(World(seed, mode, loose), "loose=$loose $mode seed=$seed")
            }
        }
        assertTrue(accepted > 1_000, "$accepted accepted")
    }

    private fun accepted(
        world: World,
        name: String,
    ): Int {
        if (world.valid.isEmpty()) return 0
        var accepted = 0
        for (condition in listOf(P256_ISSUERS, P256_ANYWHERE, P256_LEAF, P256_LEAF_SYSTEM)) {
            for (allowed in listOf(Outcome.REJECT, Outcome.ALLOW)) {
                val policy =
                    RevoktPolicy.DEFAULT
                        .newBuilder()
                        .distrustWhen(condition)
                        .rule(Rule.ONECRL, allowed)
                        .rule(Rule.CRLSET, allowed)
                        .rule(Rule.DENYLIST, allowed)
                        .build()
                val e = world.evaluate(policy)
                assertEquals(e.verdict.firedRules, assertNotNull(e.shadow(policy.form)).firedRules, name)
                if (e.verdict !is Verdict.Accepted) continue
                val path = world.reported(e)
                assertTrue(path in world.valid, "$name: the platform does not verify it")
                assertTrue(!world.distrusts(condition, path), "$name: distrusted")
                accepted++
            }
        }
        return accepted
    }

    private companion object {
        const val ROOTS = 3
        const val NAMES = 6

        /** An outer algorithm with a long-form length, which takes no key to put on a certificate. */
        val LOOSE: ByteArray = TestDer.seq(TestDer.oid(SymOids.SIGNATURE), TestDer.bytes(0x05, 0x81, 0x00))
    }
}
