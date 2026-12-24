// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.RevoktLimits
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.FixtureWorld
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The §9.1 reference walker over generated worlds: the honest key, and what each mutation does to it. */
class ReferenceWalkerTest {
    private val seeds = 0L until 60

    private fun World.walk(
        canonicalSubject: (ByteArray) -> String? = ReferenceWalker::platformCanonicalSubject,
    ): Set<String> = ReferenceWalker(anchors, verifier(), canonicalSubject).walk(presented)

    private fun WorldModel.walk(): Set<String> = render().walk()

    private fun assertUnchanged(mutation: (Long) -> List<Mutation>) {
        for (seed in seeds) {
            val m = mutation(seed)
            val world = ChainGenerator.generate(seed, m)
            assertEquals(setOf(world.honestKey), world.walk(), "seed $seed, $m (applied ${world.mutations})")
        }
    }

    @Test
    fun `an unmutated world gives the honest leaf-issuer key`() {
        for (seed in 0L until 200) {
            val world = ChainGenerator.generate(seed)
            assertEquals(setOf(world.honestKey), world.walk(), "seed $seed")
        }
    }

    @Test
    fun `Preload keeps the honest key with an anchor, and a retired copy gives it as a preload key only`() {
        for (seed in seeds) {
            val depth = 1 + (seed % 9).toInt()
            for (retired in listOf(false, true)) {
                val world = ChainGenerator.generate(seed, listOf(Preload(seed.toInt(), retired)), depth = depth)
                val at = "seed $seed, retired $retired"
                assertEquals(1, world.preload.size, at)
                val reference = ReferenceWalker(world.anchors, world.verifier(), preload = world.preload)
                val honest = setOf(world.honestKey)
                assertEquals(if (retired) emptySet() else honest, reference.walk(world.presented), at)
                assertEquals(if (retired) honest else emptySet(), reference.walkPreload(world.presented), at)
                assertEquals(reference.walkPreload(world.presented), reference.walkPreloadByName(world.presented), at)
                // Without the preload set the world is a dropped intermediate's: no key of either kind.
                val without = ReferenceWalker(world.anchors, world.verifier())
                assertEquals(emptySet(), without.walk(world.presented) + without.walkPreload(world.presented), at)
            }
        }
    }

    @Test
    fun `Preload does not apply at depth 0, and is never drawn at random`() {
        assertEquals(emptyList(), ChainGenerator.generate(3, listOf(Preload(0, true)), depth = 0).mutations)
        val rng = SplitMix64(9)
        assertTrue(List(2_000) { Mutation.random(rng) }.none { it is Preload })
    }

    @Test
    fun `DropIntermediate gives the empty set`() {
        for (seed in seeds) {
            val depth = 1 + (seed % 9).toInt()
            val world = ChainGenerator.generate(seed, listOf(DropIntermediate(seed.toInt())), depth = depth)
            assertEquals(1, world.mutations.size)
            assertEquals(emptySet(), world.walk(), "seed $seed")
        }
    }

    @Test
    fun `an unrelated end-entity issuer, which no walk offers as a candidate, adds no key`() {
        for (seed in seeds) {
            val anchor = ChainGenerator.honest(seed, depth = 1).honestAnchor
            val m = listOf(DropIntermediate(0), EndEntityIssuer(0, certifiedBy = anchor, unrelated = true))
            val world = ChainGenerator.generate(seed, m, depth = 1)
            assertEquals(2, world.mutations.size, "seed $seed")
            assertEquals(emptySet(), world.walk(), "seed $seed: the end entity's recovered key is not an issuer key")
        }
    }

    @Test
    fun `Recover of the leaf certified by an anchor adds the recovered key`() {
        for (seed in seeds) {
            val anchor = ChainGenerator.honest(seed).honestAnchor
            val world = ChainGenerator.generate(seed, listOf(Recover(0, certifiedBy = anchor)))
            assertEquals(setOf(world.honestKey, world.recoveredKeys.single()), world.walk(), "seed $seed")
        }
    }

    @Test
    fun `Recover without CertifiedBy, or of an intermediate's signature, leaves the result unchanged`() {
        assertUnchanged { listOf(Recover(0)) }
        for (seed in seeds) {
            val honest = ChainGenerator.honest(seed)
            if (honest.depth == 0) continue
            val intermediate = 1 + seed.toInt().mod(honest.depth)
            val world = ChainGenerator.generate(seed, listOf(Recover(intermediate, honest.honestAnchor)))
            assertEquals(setOf(world.honestKey), world.walk(), "seed $seed")
        }
    }

    @Test
    fun `Loop, Duplicate, Permute and DepthPad leave the result unchanged`() {
        assertUnchanged { seed -> listOf(Loop(seed.toInt())) }
        assertUnchanged { seed -> listOf(Duplicate(seed.toInt(), 3 * seed.toInt())) }
        assertUnchanged { seed -> listOf(Permute(seed)) }
        assertUnchanged { seed -> listOf(DepthPad(seed.toInt(), 1 + seed.toInt().mod(DepthPad.MAX))) }
        assertUnchanged { seed -> listOf(Loop(0), DepthPad(1, 20), Duplicate(1, 1), Duplicate(2, 5), Permute(seed)) }
    }

    @Test
    fun `the other attacker mutations and the name and algorithm world mutations leave the result unchanged`() {
        assertUnchanged { seed -> listOf(SameKeyDecoy(seed.toInt())) }
        assertUnchanged { seed -> listOf(EndEntityIssuer(0, seed.toInt()), EndEntityIssuer(seed.toInt(), 1)) }
        assertUnchanged { seed -> listOf(EndEntityIssuer(0, seed.toInt(), unrelated = true)) }
        assertUnchanged { seed -> listOf(CrossCertToNonAnchor(seed.toInt())) }
        assertUnchanged { seed -> listOf(Stuff(Stuff.MAX, related = true, at = seed.toInt())) }
        assertUnchanged { listOf(Stuff(40, related = false)) }
        assertUnchanged { seed -> listOf(SelfSignedNonAnchor(seed.toInt())) }
        assertUnchanged { seed -> listOf(NameEncoding(seed.toInt())) }
        // A copy of an honest certificate that is not strict DER, presented beside it: the clean one still links.
        assertUnchanged { seed -> listOf(ReEncode(seed.toInt(), replace = false)) }
    }

    @Test
    fun `a certificate that is not strict DER is no candidate, the leaf excepted`() {
        // Spec §9.2: the walker skips a candidate that is not strict DER and takes the leaf as given; so does the oracle.
        for (seed in 0L until 20) {
            val honest = ChainGenerator.generate(seed, depth = 2, anchors = 3)

            fun keys(m: Mutation): Set<String> {
                val w = ChainGenerator.generate(seed, listOf(m), depth = 2, anchors = 3)
                return ReferenceWalker(w.anchors, w.verifier()).walk(w.presented)
            }
            assertEquals(setOf(honest.honestKey), keys(AlgMismatch(0)), "seed $seed: the leaf")
            assertEquals(emptySet(), keys(AlgMismatch(1)), "seed $seed: the leaf's issuer")
            assertEquals(emptySet(), keys(ReEncode(1, replace = true)), "seed $seed: the leaf's issuer rewritten")
            val w = ChainGenerator.generate(seed, listOf(ReEncode(1, replace = true)), depth = 2, anchors = 3)
            val any = ReferenceWalker(w.anchors, w.verifier())
            assertEquals(setOf(honest.honestKey), any.walkAnyDer(w.presented), "seed $seed: any DER")
            assertEquals(setOf(honest.honestKey), any.walkAnyDerByName(w.presented), "seed $seed: any DER, by name")
        }
    }

    @Test
    fun `the attacker branches are reached, so made anchors their recovered keys count`() {
        for (seed in 0L until 20) {
            fun withAnchor(
                m: Mutation,
                at: Int,
            ): Set<String> {
                val w = ChainGenerator.generate(seed, listOf(m))
                return ReferenceWalker(w.anchors + w.presented[at], w.verifier()).walk(w.presented)
            }
            val honest = ChainGenerator.generate(seed)
            val recovered = ChainGenerator.generate(seed, listOf(Loop(0))).recoveredKeys.single()
            assertEquals(setOf(honest.honestKey, recovered), withAnchor(SelfSignedNonAnchor(0), 1), "seed $seed")
            assertEquals(setOf(honest.honestKey, recovered), withAnchor(Loop(0), 2), "seed $seed")
            // The pad's last certificate as the terminal: leaf plus the pad is MAX_DEPTH + 1 certificates at most.
            val longest = RevoktLimits.MAX_DEPTH
            assertEquals(setOf(honest.honestKey, recovered), withAnchor(DepthPad(0, longest), longest), "seed $seed")
            assertEquals(setOf(honest.honestKey), withAnchor(DepthPad(0, longest + 1), longest + 1), "seed $seed")
        }
    }

    @Test
    fun `UnsupportedOwnSig on the honest path gives the empty set`() {
        for (seed in seeds) {
            val world = ChainGenerator.generate(seed, listOf(UnsupportedOwnSig(seed.toInt())))
            assertEquals(emptySet(), world.walk(), "seed $seed")
        }
    }

    @Test
    fun `a path deeper than MAX_DEPTH is a dead end`() {
        // depth intermediates make a path of depth + 2 certificates; MAX_DEPTH + 1 is the most a path holds.
        for (seed in 0L until 5) {
            val longest = ChainGenerator.generate(seed, depth = RevoktLimits.MAX_DEPTH - 1)
            assertEquals(setOf(longest.honestKey), longest.walk(), "seed $seed")
            val deeper = ChainGenerator.generate(seed, depth = RevoktLimits.MAX_DEPTH)
            assertEquals(emptySet(), deeper.walk(), "seed $seed")
        }
        // The same bound on an attacker branch: a recovered key on the leaf, its chain certified by the root.
        for (length in listOf(RevoktLimits.MAX_DEPTH - 1, RevoktLimits.MAX_DEPTH)) {
            val model = ChainGenerator.honest(11, depth = 0)
            val root = model.honestPath.last()
            val keys = List(length) { if (it == 0) model.recover(model.honestPath[0]) else model.freshKey() } + root.key
            val names = List(length) { if (it == 0) root.subject else model.freshName("Branch") } + root.subject
            val branch = List(length) { model.issue(names[it], names[it + 1], keys[it], keys[it + 1]) }
            model.insertAfterLeaf(*branch.toTypedArray())
            // [leaf, branch, root] holds length + 2 certificates.
            val reaches = length + 2 <= RevoktLimits.MAX_DEPTH + 1
            assertEquals(setOfNotNull(root.key.hex, keys[0].hex.takeIf { reaches }), model.walk(), "branch of $length")
        }
    }

    @Test
    fun `a leaf that is an anchor gives its own key`() {
        val world = ChainGenerator.generate(4)
        val anchor = world.anchors[world.honestAnchor]
        val rootKey =
            ChainGenerator
                .honest(4)
                .honestPath
                .last()
                .key.hex
        val keys = ReferenceWalker(world.anchors, world.verifier()).walk(listOf(anchor) + world.presented)
        assertEquals(setOf(rootKey), keys)
    }

    @Test
    fun `an unrelated presented issuer never counts`() {
        for (seed in 0L until 20) {
            val model = ChainGenerator.honest(seed, depth = 1)
            val leaf = model.honestPath[0]
            val intermediate = model.honestPath[1]
            val root = model.honestPath.last()
            val key = model.recover(leaf)
            model.insertAfterLeaf(model.issue(model.freshName("Unrelated"), root.subject, key, root.key))
            assertEquals(setOf(intermediate.key.hex), model.walk(), "seed $seed with the related issuer")
            model.presented.remove(intermediate)
            assertEquals(emptySet(), model.walk(), "seed $seed without it")
        }
    }

    @Test
    fun `a certificate repeating the leaf's raw subject and SPKI is never a candidate`() {
        // A self-issued leaf whose own key verifies it, and C, a CA certificate for that key and name under the root.
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        val name = w.name("Self-issued")
        val key = w.leafKey()
        val leaf = w.cert("L", name, name, key, signer = w.key()).also { w.verifies(it, key) }
        val copy = w.cert("C", name, root.subject, key, signer = root.key)
        val walker = ReferenceWalker(listOf(root.der), SymVerifier(w.ok, emptySet()))
        assertEquals(emptySet(), walker.walk(listOf(leaf.der, copy.der)))
        assertEquals(emptySet(), walker.walkByName(listOf(leaf.der, copy.der)))
    }

    @Test
    fun `walkByName drops links related by SKI alone`() {
        // The leaf's issuer name matches nothing; its AKI keyIdentifier matches I's SKI.
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        val iKey = w.key()
        val i =
            w.cert(
                "I",
                w.name("Intermediate"),
                root.subject,
                iKey,
                signer = root.key,
                extensions = listOf(FixtureWorld.ski(iKey)),
            )
        val aki = TestDer.seq(TestDer.tlv(0x80, iKey.keyIdentifier))
        val leaf =
            w.cert(
                "L",
                w.name("leaf.example"),
                w.name("Elsewhere"),
                signer = iKey,
                extensions = listOf(FixtureWorld.aki(aki)),
                key = w.leafKey(),
            )
        val walker = ReferenceWalker(listOf(root.der), SymVerifier(w.ok, emptySet()))
        assertEquals(setOf(i.keyHash.hex()), walker.walk(listOf(leaf.der, i.der)))
        assertEquals(emptySet(), walker.walkByName(listOf(leaf.der, i.der)))
    }

    @Test
    fun `a canonical name match is related, and a null or throwing canonicaliser is no match`() {
        // Worlds without key identifiers whose leaf is issued by a root that is not presented: the root is reachable
        // from the store only, so only as a related candidate.
        val worlds =
            (0L until 200)
                .map { it to ChainGenerator.honest(it, depth = 0) }
                .filter { (_, m) -> !m.keyIdentifiers && m.presented.size == 1 }
                .take(10)
        assertTrue(worlds.size == 10)
        for ((seed, _) in worlds) {
            val world = ChainGenerator.generate(seed, listOf(NameEncoding(0)), depth = 0)
            assertEquals(setOf(world.honestKey), world.walk(), "seed $seed")
            assertEquals(emptySet(), world.walk { null }, "seed $seed")
            assertEquals(emptySet(), world.walk { error("canonicaliser failed") }, "seed $seed")
            val honest = ChainGenerator.generate(seed, depth = 0)
            assertEquals(setOf(honest.honestKey), honest.walk { null }, "seed $seed: raw bytes still match")
        }
    }

    @Test
    fun `a recovered key survives a world mutation of its certificate`() {
        for (seed in seeds) {
            val anchor = ChainGenerator.honest(seed).honestAnchor
            val world = ChainGenerator.generate(seed, listOf(Recover(0, anchor), NameEncoding(0)))
            assertEquals(setOf(world.honestKey, world.recoveredKeys.single()), world.walk(), "seed $seed")
        }
    }

    @Test
    fun `a throwing verifier is a link not verified, never a throw`() {
        for (seed in seeds) {
            val world = ChainGenerator.generate(seed, listOf(Stuff(10, related = true)))
            val honest = ChainGenerator.honest(seed).honestPath.map { it.key.spki.toByteString() }

            fun throwingOn(throws: (ByteArray) -> Boolean) =
                object : SignatureVerifier by world.verifier() {
                    override fun verify(
                        sigAlg: ByteArray,
                        spki: ByteArray,
                        message: ByteArray,
                        signature: ByteArray,
                    ): VerifyResult {
                        check(!throws(spki)) { "verifier failed" }
                        return world.verifier().verify(sigAlg, spki, message, signature)
                    }
                }
            val onJunk = throwingOn { it.toByteString() !in honest }
            assertEquals(
                setOf(world.honestKey),
                ReferenceWalker(world.anchors, onJunk).walk(world.presented),
                "seed $seed",
            )
            val onHonest = throwingOn { it.toByteString() == honest[1] }
            assertEquals(emptySet(), ReferenceWalker(world.anchors, onHonest).walk(world.presented), "seed $seed")
        }
    }

    /** leaf → I → P with I and P preloaded and no anchor above them, and a second issuer J of the leaf under preload Q. */
    private class Nested {
        val w = FixtureWorld()
        val root = w.root("R", "Unrelated Root")
        val p = w.cert("P", w.name("P"), w.name("Gone P"))
        val i = w.cert("I", w.name("I"), p.subject, signer = p.key)
        val q = w.cert("Q", w.name("Q"), w.name("Gone Q"))
        val j = w.cert("J", w.name("I"), q.subject, signer = q.key)
        val leaf = w.cert("L", w.name("leaf.example"), i.subject, w.leafKey(), i.key)

        init {
            w.verifies(leaf, j.key)
        }

        fun clean(
            vararg listed: FixtureCert,
            preload: List<FixtureCert> = listOf(i, p),
        ): Pair<Set<String>, Set<String>> {
            val hashes = listed.map { it.bytesHashHex }.toSet()
            val reference =
                ReferenceWalker(
                    listOf(root.der),
                    SymVerifier(w.ok, SymOids.UNSUPPORTED),
                    preload = preload.map { it.der },
                    listed = { der -> der.toByteString().sha256().hex() in hashes },
                )
            val presented = listOf(leaf.der)
            return reference.walkClean(presented) to reference.walkCleanByName(presented)
        }
    }

    @Test
    fun `walkClean counts a preload path only where it ends, so a listed P above I leaves no clean path (B170)`() {
        val n = Nested()
        val iKey = setOf(n.i.keyHashHex)
        assertEquals(iKey to iKey, n.clean(), "nothing listed: leaf → I → P is clean")
        // leaf → I ends at P, not at I: with P listed, the prefix leaf → I is no clean path.
        assertEquals(emptySet<String>() to emptySet(), n.clean(n.p))
        assertEquals(emptySet<String>() to emptySet(), n.clean(n.i))
        // A second branch, leaf → J → Q, clean, gives J's key alone.
        val both = n.clean(n.p, preload = listOf(n.i, n.p, n.j, n.q))
        assertEquals(setOf(n.j.keyHashHex) to setOf(n.j.keyHashHex), both)
        // A listed leaf has no clean path.
        assertEquals(emptySet<String>() to emptySet(), n.clean(n.leaf, preload = listOf(n.i, n.p, n.j, n.q)))
    }

    @Test
    fun `walkClean over anchors drops paths through a listed certificate, and the kind follows the anchors`() {
        val w = FixtureWorld()
        val a = w.root("A", "Root A")
        val b = w.root("B", "Root B")
        val i = w.cert("I", w.name("I"), a.subject, signer = a.key)
        val ib = w.cert("I_B", w.name("I"), b.subject, signer = b.key)
        val p = w.cert("P", w.name("I"), w.name("Gone"))
        val leaf = w.cert("L", w.name("leaf.example"), i.subject, w.leafKey(), i.key)
        w.verifies(leaf, ib.key)
        w.verifies(leaf, p.key)

        fun clean(vararg listed: FixtureCert): Set<String> {
            val hashes = listed.map { it.bytesHashHex }.toSet()
            val reference =
                ReferenceWalker(
                    listOf(a.der, b.der),
                    SymVerifier(w.ok, SymOids.UNSUPPORTED),
                    preload = listOf(p.der),
                    listed = { der -> der.toByteString().sha256().hex() in hashes },
                )
            return reference.walkClean(listOf(leaf.der, i.der, ib.der))
        }
        assertEquals(setOf(i.keyHashHex, ib.keyHashHex), clean())
        assertEquals(setOf(ib.keyHashHex), clean(i))
        assertEquals(setOf(ib.keyHashHex), clean(a))
        // Every anchor path listed: the clean PRELOAD path to P is not of the kind aggregated, so nothing is clean.
        assertEquals(emptySet(), clean(i, ib))
    }
}
