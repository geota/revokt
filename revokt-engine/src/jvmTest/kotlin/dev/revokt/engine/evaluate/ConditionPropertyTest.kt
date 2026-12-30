// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.DistrustCondition
import dev.revokt.Outcome
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.Conditions.P256_ANYWHERE
import dev.revokt.engine.evaluate.Conditions.P256_ISSUERS
import dev.revokt.engine.evaluate.Conditions.P256_LEAF
import dev.revokt.engine.evaluate.Conditions.P256_LEAF_SYSTEM
import dev.revokt.engine.walker.AnchorOrigins
import dev.revokt.engine.walker.bytesHash
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.SplitMix64
import okio.ByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * What a condition promises (docs/design/evaluation.md §7), over generated worlds: roots the platform ships or not,
 * issuers cross-signed under several of them, P-256 keys, certificates out of date, a preload, a OneCRL listing, and
 * the server's free choice of what it presents in which order. Each verdict is held against [World.paths], every path
 * there is by a search of its own. A world is a function of its seed, which every message names.
 */
class ConditionPropertyTest {
    /** One certificate of the world, with what the oracle reads. */
    private class Node(
        val cert: FixtureCert,
        val name: Int,
        /** The parent's name: a root is its own. */
        val issuer: Int,
        val p256: Boolean,
        val inDate: Boolean,
    )

    private class World(
        seed: Long,
    ) {
        private val rng = SplitMix64(seed)
        val cw = ConditionWorld()

        private fun chance(n: Int): Boolean = rng.nextInt(n) == 0

        /** Names 0 to 2 are roots, 3 to 6 issuers; each name has one key. */
        private val p256 = List(ROOTS + ISSUERS) { chance(3) }
        private val keys = p256.map { if (it) cw.p256() else cw.w.key() }
        val roots =
            List(ROOTS) { n -> Node(cw.w.root("R$n", "Root $n", keys[n]), n, n, p256[n], inDate = true) }
        private val issuers =
            (ROOTS until ROOTS + ISSUERS).flatMap { n ->
                List(rng.nextInt(1, 4)) { issuer(n, parent = rng.nextInt(n)) }
            }
        private val leafIssuer = rng.nextInt(ROOTS, ROOTS + ISSUERS)
        private val leafP256 = chance(3)
        val leaf =
            issuers.first { it.name == leafIssuer }.cert.let { if (leafP256) cw.p256Leaf(it) else cw.leaf(it) }
        val added = roots.filter { chance(2) }.map { it.cert }
        val anchors = roots.filter { !chance(4) }.ifEmpty { roots.take(1) }
        val presented = rng.shuffled(issuers.filter { !chance(5) })
        val preload = issuers.filter { chance(6) }
        val listed = issuers.filter { chance(8) }

        /** What the platform says of the roots: all of it three times in four. */
        val origins: AnchorOrigins =
            if (chance(4)) AnchorOrigins.NONE else cw.origins(roots.map { it.cert }, added)
        val byHash: Map<ByteString, Node> = (roots + issuers).associateBy { it.cert.bytesHash }

        private fun issuer(
            n: Int,
            parent: Int,
        ): Node {
            val inDate = !chance(4)
            val make = { cw.w.cert("I$n", cw.w.name("Issuer $n"), nameOf(parent), keys[n], keys[parent]) }
            return Node(if (inDate) make() else cw.expired(make), n, parent, p256[n], inDate)
        }

        private val blockedNames = List(2) { rng.nextInt(ROOTS + ISSUERS) }.toSet()

        /** A condition that names two of the CAs by their keys. */
        val blocked: DistrustCondition =
            Conditions.blocking(
                *(roots + issuers)
                    .filter {
                        it.name in blockedNames
                    }.distinctBy { it.name }
                    .map { it.cert }
                    .toTypedArray(),
            )

        private val datedRoot = rng.nextInt(ROOTS)

        /** A condition on a leaf issued from 2020 on, as each here is, below one root by its key. */
        val dated: DistrustCondition = Conditions.dated(roots[datedRoot].cert, FROM_2020)

        /** The conditions that name keys of this world. */
        val own = listOf(blocked, dated)

        private fun nameOf(n: Int): ByteArray = cw.w.name(if (n < ROOTS) "Root $n" else "Issuer $n")

        /** Every path of presented certificates from the leaf's issuer to an anchor. */
        fun paths(): List<List<Node>> = above(leafIssuer)

        private fun above(name: Int): List<List<Node>> =
            if (name < ROOTS) {
                anchors.filter { it.name == name }.map { listOf(it) }
            } else {
                presented.filter { it.name == name }.flatMap { c -> above(c.issuer).map { listOf(c) + it } }
            }

        /** Whether [condition], by its definition, distrusts something on the leaf's path through [issuers]. */
        fun distrusts(
            condition: Any,
            issuers: List<Node>,
        ): Boolean {
            val root = issuers.last()
            val system = origins === AnchorOrigins.NONE || root.cert !in added || root.name >= ROOTS
            return when (condition) {
                P256_ISSUERS -> system && issuers.any { it.p256 }
                P256_ANYWHERE -> leafP256 || issuers.any { it.p256 }
                P256_LEAF -> leafP256
                blocked -> issuers.any { it.name in blockedNames }
                dated -> root.name == datedRoot
                else -> leafP256 && system
            }
        }

        fun evaluate(
            policy: RevoktPolicy,
            origins: AnchorOrigins = this.origins,
        ): Evaluated =
            cw
                .run(
                    listOf(leaf) + presented.map { it.cert },
                    anchors.map { it.cert },
                    policy,
                    origins = origins,
                    preload = preload.map { it.cert },
                    snapshot = listed(*listed.map { it.cert }.toTypedArray()),
                ).evaluate(keepAnswers = true)
    }

    private val conditions = listOf(P256_ISSUERS, P256_ANYWHERE, P256_LEAF, P256_LEAF_SYSTEM)

    /** No exemptions, and every rule rejects. */
    private val strictest =
        Rule.entries
            .fold(RevoktPolicy.STRICT.newBuilder()) { b, rule -> b.rule(rule, Outcome.REJECT) }
            .build()

    @Test
    fun `an accepted chain has a path in date, unlisted and tested in full, and a chain with one is accepted`() {
        val seen = HashMap<String, Int>()
        for (seed in 1L..WORLDS) {
            val world = World(seed)
            val good = world.paths().filter { p -> p.all { it.inDate && it !in world.listed } }
            for (condition in conditions + world.own) {
                val at = "seed $seed, $condition"
                val e = world.evaluate(RevoktPolicy.DEFAULT.distrusting(condition))
                val accepted = e.verdict is Verdict.Accepted
                if (accepted) {
                    assertAcceptedPath(world, condition, e, at)
                } else {
                    assertTrue(
                        good.all { world.distrusts(condition, it) },
                        "$at: rejected with ${e.verdict.firedRules}",
                    )
                }
                seen.merge(if (accepted) "accepted" else "${e.verdict.firedRules.sorted()}", 1, Int::plus)
                val moved = distrusted(e.verdict).any { !it.onReportedPath }
                if (accepted && moved) seen.merge("moved", 1, Int::plus)
            }
        }
        // The property says something only where each kind of answer is generated.
        for (kind in listOf(
            "accepted",
            "moved",
            "[DISTRUST_CONDITION]",
            "[DISTRUST_CONDITION_UNCHECKED]",
            "[DISTRUST_CONDITION, DISTRUST_CONDITION_UNCHECKED]",
        )) {
            assertTrue(seen.getOrDefault(kind, 0) > WORLDS / 50, "$kind is generated: $seen")
        }
    }

    private fun assertAcceptedPath(
        world: World,
        condition: Any,
        e: Evaluated,
        at: String,
    ) {
        val hashes = e.detail().reportedPathSha256s
        assertEquals(world.leaf.bytesHash, hashes.first(), at)
        val path = hashes.drop(1).map { assertNotNull(world.byHash[it], at) }
        assertTrue(path.all { it.inDate && it !in world.listed }, "$at: ${path.map { it.cert.label }}")
        assertTrue(!world.distrusts(condition, path), "$at: ${path.map { it.cert.label }}")
        val leafOnly = condition == P256_LEAF || condition == P256_LEAF_SYSTEM
        assertTrue(leafOnly || e.detail().terminalKind == TerminalKind.ANCHOR, at)
        assertTrue(distrusted(e.verdict).none { it.onReportedPath }, at)
        assertTrue(
            setOf(Rule.DISTRUST_CONDITION, Rule.DISTRUST_CONDITION_UNCHECKED).none { it in e.verdict.firedRules },
            at,
        )
    }

    @Test
    fun `a condition never turns a rejection into an acceptance where every rule rejects`() {
        var rejected = 0
        for (seed in 1L..WORLDS) {
            val world = World(seed)
            if (world.evaluate(strictest).verdict !is Verdict.Rejected) continue
            rejected++
            for (condition in conditions + world.own) {
                val v = world.evaluate(strictest.distrusting(condition)).verdict
                assertTrue(v is Verdict.Rejected, "seed $seed, $condition")
            }
        }
        assertTrue(rejected > WORLDS / 10, "$rejected")
    }

    @Test
    fun `without a condition where a root comes from changes nothing, and neither new rule nor finding appears`() {
        for (seed in 1L..WORLDS) {
            val world = World(seed)
            for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
                val v = world.evaluate(policy).verdict
                val none = world.evaluate(policy, AnchorOrigins.NONE).verdict
                assertEquals(none.firedRules, v.firedRules, "seed $seed")
                assertEquals(none.findings, v.findings, "seed $seed")
                assertTrue(
                    Rule.DISTRUST_CONDITION !in v.firedRules && Rule.DISTRUST_CONDITION_UNCHECKED !in v.firedRules,
                    "seed $seed",
                )
                assertEquals(emptyList(), distrusted(v), "seed $seed")
            }
        }
    }

    @Test
    fun `a preload path is not reported while a path in date ends at an anchor`() {
        var both = 0
        for (seed in 1L..WORLDS) {
            val world = World(seed)
            if (world.preload.isEmpty() || world.paths().none { p -> p.all { it.inDate } }) continue
            both++
            for (condition in conditions + world.own) {
                val e = world.evaluate(RevoktPolicy.DEFAULT.distrusting(condition))
                assertEquals(TerminalKind.ANCHOR, e.detail().terminalKind, "seed $seed, $condition")
            }
        }
        assertTrue(both > WORLDS / 20, "$both")
    }

    @Test
    fun `a shadow gives the verdict its policy gives alone, and leaves the enforced one as it was`() {
        for (seed in 1L..WORLDS / 4) {
            val world = World(seed)
            for (enforced in conditions + world.own + null) {
                val e = world.evaluate(RevoktPolicy.DEFAULT.distrusting(enforced))
                val before = e.verdict.toString()
                for (shadow in conditions + world.own + null) {
                    val alone = world.evaluate(RevoktPolicy.DEFAULT.distrusting(shadow)).verdict
                    val v = assertNotNull(e.shadow(RevoktPolicy.DEFAULT.distrusting(shadow).form))
                    assertEquals(alone.findings, v.findings, "seed $seed, $enforced, $shadow")
                    assertEquals(alone.firedRules, v.firedRules, "seed $seed, $enforced, $shadow")
                }
                assertEquals(before, e.verdict.toString(), "seed $seed")
            }
        }
    }

    private companion object {
        const val WORLDS = 800L
        const val ROOTS = 3
        const val ISSUERS = 4
        const val FROM_2020 = 1_577_836_800L
    }
}
