// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.PathStatus
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.crlset.CrlSetFile
import dev.revokt.engine.crlset.CrlSetGeneration
import dev.revokt.engine.crlset.TestCrlSet
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.Honest
import dev.revokt.testing.SplitMix64
import dev.revokt.testing.SymKey
import dev.revokt.testing.WalkerRowsAs
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * onecrl.md §4 "With no path" as a property: while a listed intermediate whose key an attacker holds is presented, or
 * the listed certificate is an anchor that is not, nothing the attacker adds turns the rejection into an accept, whatever shapes its sub-CAs and leaf have, for each
 * L1/L2 dataset and in both presets. A world is a function of its seed, which every message names.
 */
class NoPathPropertyTest {
    /** Extensions an attacker's CA may carry: those that make revokt refuse it, those it does not read, and none. */
    private val shapes: List<List<ByteArray>> =
        listOf(
            emptyList(),
            listOf(TestDer.extension("2.5.29.37", TestDer.seq(TestDer.oid("1.3.6.1.5.5.7.3.3")))),
            listOf(excludedDirectory()),
            // A second basicConstraints, a CA bit left at its default, and one that does not read.
            listOf(TestDer.basicConstraints(ca = false)),
            listOf(TestDer.extension("2.5.29.19", TestDer.bytes(0xff))),
            listOf(TestDer.extension("2.5.29.15", TestDer.tlv(0x03, TestDer.bytes(7, 0x80)), critical = true)),
            listOf(TestDer.extension("1.2.3.4", TestDer.tlv(0x05), critical = true)),
            // Not strict DER, and not read by the parser at all.
            listOf(TestDer.tlv(0x31, TestDer.oid("1.2.3.4"), TestDer.tlv(0x04))),
            listOf(TestDer.seq(TestDer.oid("1.2.3.4"), TestDer.tlv(0xa4, TestDer.tlv(0x04)))),
        )

    private fun excludedDirectory(): ByteArray {
        val name =
            TestDer.seq(
                TestDer.tlv(0x31, TestDer.seq(TestDer.oid("2.5.4.3"), TestDer.tlv(0x0c, TestDer.ascii("x")))),
            )
        val excluded = TestDer.tlv(0xa1, TestDer.seq(TestDer.tlv(0xa4, name)))
        return TestDer.extension("2.5.29.30", TestDer.seq(excluded), critical = true)
    }

    private class Attack(
        val honest: Honest,
        val listed: FixtureCert,
        val presented: List<ByteArray>,
    )

    /**
     * A chain of zero to three sub-CAs under the listed intermediate, or under the listed root ([anchor]), which is not
     * presented; a leaf; and certificates of no use, shuffled.
     */
    private fun attack(
        rng: SplitMix64,
        anchor: Boolean,
        spares: Boolean,
    ): Attack {
        val h = Honest()
        val w = h.w
        val listed = if (anchor) h.root else h.intermediate
        val added = ArrayList<FixtureCert>()
        var parent: FixtureCert = listed
        repeat(rng.nextInt(4)) { n ->
            // Self-issued one time in four, and under a key the attacker reuses one time in four.
            val subject = if (rng.nextInt(4) == 0) parent.subject else w.name("Sub $n")
            val key = if (rng.nextInt(4) == 0) listed.key else w.key()
            parent =
                w.cert(
                    "X$n",
                    subject,
                    parent.subject,
                    key,
                    signer(rng, parent, sure = anchor && parent === listed),
                    extensions = shapes[rng.nextInt(shapes.size)],
                )
            added += parent
        }
        repeat(rng.nextInt(3)) { n -> added += w.cert("S$n", w.name("Stray $n"), w.name("Nobody $n")) }
        val leaf =
            // With no sub-CA under an anchor the leaf is what it signed, so not one of the first two.
            when (if (anchor && parent === listed) rng.nextInt(2, 6) else rng.nextInt(6)) {
                0 -> {
                    h.leaf.der
                }

                1 -> {
                    TestDer.seq(TestDer.tlv(0x05))
                }

                2 -> {
                    leaf(
                        rng,
                        h,
                        parent,
                        listOf(WalkerRowsAs.san(TestDer.tlv(0x86, TestDer.ascii("https://a.example/")))),
                    )
                }

                3 -> {
                    leaf(rng, h, parent, shapes[rng.nextInt(shapes.size)])
                }

                else -> {
                    leaf(rng, h, parent, emptyList())
                }
            }
        if (spares) added += spares(rng, h, listed)
        val rest = rng.shuffled(added.map { it.der } + if (anchor) emptyList() else listOf(listed.der))
        return Attack(h, listed, listOf(leaf) + rest)
    }

    /** One to three more certificates for [listed]'s name and key, not listed and not in date, under the other anchor. */
    private fun spares(
        rng: SplitMix64,
        h: Honest,
        listed: FixtureCert,
    ): List<FixtureCert> {
        val dates = listOf("250101000000Z" to "270101000000Z", "270201000000Z" to "290101000000Z")
        return List(rng.nextInt(1, 4)) { n ->
            val (from, to) = dates[rng.nextInt(2)]
            val validity = TestDer.seq(TestDer.tlv(0x17, TestDer.ascii(from)), TestDer.tlv(0x17, TestDer.ascii(to)))
            h.w.withValidity(validity) { h.w.cert("T$n", listed.subject, other(h).subject, listed.key, other(h).key) }
        }
    }

    private val others = HashMap<Honest, FixtureCert>()

    /** A second anchor of [h]'s world, never listed. */
    private fun other(h: Honest): FixtureCert = others.getOrPut(h) { h.w.root("B", "Root B") }

    /** The parent's key, or none at all unless [sure]: a link that does not matter to the property may be broken. */
    private fun signer(
        rng: SplitMix64,
        parent: FixtureCert,
        sure: Boolean,
    ): SymKey? = parent.key.takeIf { rng.nextInt(8) != 0 || sure }

    private fun leaf(
        rng: SplitMix64,
        h: Honest,
        parent: FixtureCert,
        extensions: List<ByteArray>,
    ): ByteArray =
        h.w
            .cert(
                "L",
                h.w.name("a.example"),
                parent.subject,
                h.w.leafKey(),
                signer(rng, parent, sure = parent === h.root),
                extensions = extensions,
            ).der

    /** Each dataset listing [listed]: by key, by certificate, and by serial under the anchor's key, an anchor by its own. */
    private fun evidence(
        h: Honest,
        listed: FixtureCert,
    ): List<Pair<Dataset, PathEvidence>> {
        val key = listed.keyHash
        val file =
            if (listed === h.root) {
                TestCrlSet().set("BlockedSPKIs", TestCrlSet.list(key.toByteArray()))
            } else {
                TestCrlSet().record(h.root.keyHash.toByteArray(), WalkerCerts.cert(listed.der).serial)
            }
        val crlSet = CrlSetFile.parse(file.bytes())
        return listOf(
            Dataset.DENYLIST to
                PathEvidence { path, i -> if (path[i]?.spkiHash == key) listOf(null) else emptyList() },
            Dataset.ONECRL to listing(listed),
            Dataset.CRLSET to CrlSetGeneration("0".repeat(64), "1", crlSet),
        )
    }

    private fun evaluate(
        h: Honest,
        presented: List<ByteArray>,
        evidence: Pair<Dataset, PathEvidence>,
        policy: RevoktPolicy,
    ): Verdict = Run.of(world(h, presented), policy, layers(evidence)).evaluate().verdict

    private fun world(
        h: Honest,
        presented: List<ByteArray>,
    ): WalkerFixture {
        val anchors = listOfNotNull(h.root, others[h]).map { it.der }
        return WalkerFixture("np", "", presented, anchors, h.w.ok, ExpectedWalk(ExpectedWalk.Kind.NOT_FOUND))
    }

    @Test
    fun `nothing an attacker adds to a listed intermediate's chain turns the rejection into an accept`() =
        assertRejected(anchor = false)

    @Test
    fun `nor does anything it adds under a listed anchor that is not presented`() = assertRejected(anchor = true)

    /** onecrl.md §4 "In date": the spares give the chain clean paths, but none in date. */
    @Test
    fun `nor do certificates out of date for the listed one's name and key, under another anchor`() {
        assertRejected(anchor = false, spares = true)
        assertRejected(anchor = true, spares = true)
    }

    /**
     * Spec §5.1 step 7 "With no path": the holder of a revoked leaf chooses which certificates of its issuer's name and
     * key it presents, one the parser reads among them, and what else.
     */
    @Test
    fun `no choice of issuer certificates hides a revoked leaf, and an unrevoked one is never REVOKED`() {
        val seen = HashMap<PathStatus, Int>()
        for (seed in 1L..WORLDS) {
            val rng = SplitMix64(seed)
            val h = Honest()
            val key = h.intermediate.keyHash
            // The last two shapes are the ones the parser rejects.
            val readable = shapes.size - 2
            val issuers =
                List(rng.nextInt(1, 4)) { n ->
                    val shape = shapes[rng.nextInt(if (n == 0) readable else shapes.size)]
                    val signer = if (n == 0) h.root.key else h.root.key.takeIf { rng.nextInt(4) != 0 }
                    h.w.cert(
                        "I$n",
                        h.intermediate.subject,
                        h.root.subject,
                        h.intermediate.key,
                        signer,
                        extensions = shape,
                    )
                }
            val strays = List(rng.nextInt(3)) { n -> h.w.cert("S$n", h.w.name("Stray $n"), h.w.name("Nobody $n")) }
            val presented = listOf(h.leaf.der) + rng.shuffled((issuers + strays).map { it.der })
            for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
                val revoked = StubEngine { if (it == key) CrliteQueryResult.REVOKED else CrliteQueryResult.NOT_REVOKED }
                val v = Run.of(world(h, presented), policy, engine = revoked).evaluate().verdict
                if (v !is Verdict.Rejected) fail("seed $seed: accepted with ${v.firedRules}, ${v.path}")
                assertEquals(Rule.REVOKED, v.rejectingRule, "seed $seed: ${v.firedRules}, ${v.path}")
                seen.merge(v.path.status, 1, Int::plus)
                // Only another key's answer: it is not the leaf's issuer.
                val other = StubEngine { if (it == key) CrliteQueryResult.NOT_REVOKED else CrliteQueryResult.REVOKED }
                val good = Run.of(world(h, presented), policy, engine = other).evaluate().verdict
                assertTrue(Rule.REVOKED !in good.firedRules, "seed $seed: ${good.firedRules}")
            }
        }
        for (status in listOf(PathStatus.FOUND, PathStatus.NO_ISSUER)) {
            assertTrue(seen.getOrDefault(status, 0) > WORLDS / 4, "$status is generated: $seen")
        }
    }

    private fun assertRejected(
        anchor: Boolean,
        spares: Boolean = false,
    ) {
        val seen = HashMap<PathStatus, Int>()
        for (seed in 1L..WORLDS) {
            val attack = attack(SplitMix64(seed), anchor, spares)
            for (evidence in evidence(attack.honest, attack.listed)) {
                for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
                    seen.merge(rejected(seed, attack, evidence, policy), 1, Int::plus)
                }
            }
        }
        // The property says something only where revokt finds no path, by each route, and where it finds one.
        for (status in listOf(PathStatus.FOUND, PathStatus.NO_ISSUER, PathStatus.PARSE_FAILED)) {
            assertTrue(seen.getOrDefault(status, 0) > WORLDS / 4, "$status is generated: $seen")
        }
        others.clear()
    }

    /** The status [attack]'s chain is rejected with, as the honest chain is; fails when it is accepted. */
    private fun rejected(
        seed: Long,
        attack: Attack,
        evidence: Pair<Dataset, PathEvidence>,
        policy: RevoktPolicy,
    ): PathStatus {
        val h = attack.honest
        val honest = evaluate(h, listOf(h.leaf.der, h.intermediate.der), evidence, policy)
        assertIs<Verdict.Rejected>(honest, "seed $seed: the honest chain")
        val v = evaluate(h, attack.presented, evidence, policy)
        if (v !is Verdict.Rejected) fail("seed $seed, ${evidence.first}: accepted with ${v.firedRules}, ${v.path}")
        return v.path.status
    }

    private companion object {
        const val WORLDS = 600L
    }
}
