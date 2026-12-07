// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.RevoktTestingApi

/**
 * One §9.1 mutation of a [WorldModel]: named (its class), with every free choice an explicit selector, so a mutation
 * list is the whole structured input. A selector picks from a list modulo its size, so any `Int` is valid. A mutation
 * that does not apply to a world (for example [DropIntermediate] at depth 0) leaves it unchanged and returns false.
 * Attacker certificates are inserted right after the leaf, ahead of every honest issuer the server sends; [Permute]
 * reorders them. [ChainGenerator.generate] applies every [WorldMutation] before any [AttackerMutation]. [random] draws
 * every kind but [Preload], which fills the world's preload set and so needs a walk that passes it to the candidate
 * index; the walker fuzzer's input names it.
 */
@RevoktTestingApi
public sealed interface Mutation {
    /** Applies this mutation; false when it does not apply and the world is unchanged. */
    public fun applyTo(model: WorldModel): Boolean

    public val name: String get() = this::class.simpleName.orEmpty()

    @RevoktTestingApi
    public companion object {
        private val kinds: List<(SplitMix64) -> Mutation> =
            listOf(
                { r -> NameEncoding(r.nextInt()) },
                { r -> AlgMismatch(r.nextInt()) },
                { r -> UnsupportedOwnSig(r.nextInt()) },
                { r -> DropIntermediate(r.nextInt()) },
                { r -> Recover(r.nextInt(), if (r.nextBoolean()) r.nextInt() else null) },
                { r -> EndEntityIssuer(r.nextInt(), r.nextInt(), r.nextBoolean()) },
                { r -> SameKeyDecoy(r.nextInt()) },
                { r -> CrossCertToNonAnchor(r.nextInt()) },
                { r -> Stuff(r.nextInt(0, Stuff.MAX + 1), r.nextBoolean(), r.nextInt()) },
                { r -> SelfSignedNonAnchor(r.nextInt()) },
                { r -> Loop(r.nextInt()) },
                { r -> Permute(r.nextLong()) },
                { r -> Duplicate(r.nextInt(), r.nextInt()) },
                { r -> DepthPad(r.nextInt(), r.nextInt(1, DepthPad.MAX + 1)) },
                { r -> ReEncode(r.nextInt(), r.nextBoolean()) },
            )

        /** A random mutation drawn from [rng], every kind equally likely. */
        public fun random(rng: SplitMix64): Mutation = kinds[rng.nextInt(kinds.size)](rng)
    }
}

/** The world mutations of §9.1: honest-world variation, not an attack. Each targets an honest leaf or intermediate. */
@RevoktTestingApi
public sealed interface WorldMutation : Mutation

/** The attacker mutations of §9.1: certificates and links a server can add without any honest CA's key. */
@RevoktTestingApi
public sealed interface AttackerMutation : Mutation

private fun <T> List<T>.pick(selector: Int): T = this[selector.mod(size)]

/**
 * Re-encodes the issuer name of an honest leaf or intermediate ([target]) in the other string type (UTF8String and
 * PrintableString): its raw bytes no longer equal the issuer's subject, its `X500Principal` canonical form still does.
 * The issuer re-signs the certificate.
 */
@RevoktTestingApi
public data class NameEncoding(
    public val target: Int = 0,
) : WorldMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val c = model.honestChildren.pick(target)
        model.replace(c, c.copy(issuer = c.issuer.copy(printable = !c.issuer.printable)))
        return true
    }
}

/**
 * Writes NULL parameters into the outer `signatureAlgorithm` of an honest leaf or intermediate ([target]) while the TBS
 * `signature` keeps them absent: the NULL-vs-absent mismatch of the §9.2 D7 corpus. The OID-mismatch form (walker
 * fixture (r)) is not generated: the JDK's `CertificateFactory` rejects it ("Signature algorithm mismatch"), and every
 * generated certificate must parse there.
 */
@RevoktTestingApi
public data class AlgMismatch(
    public val target: Int = 0,
) : WorldMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val c = model.honestChildren.pick(target)
        model.replace(c, c.copy(outerNullParameters = true))
        return true
    }
}

/**
 * Re-issues an honest leaf or intermediate ([target]) under [SymOids.UNSUPPORTED_SIGNATURE], in the TBS and the outer
 * `signatureAlgorithm`. Its link stays in [World.ok]: only the probe stops it. Never an anchor, whose self-signature is
 * never verified.
 */
@RevoktTestingApi
public data class UnsupportedOwnSig(
    public val target: Int = 0,
) : WorldMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val c = model.honestChildren.pick(target)
        model.replace(c, c.copy(sigOid = SymOids.UNSUPPORTED_SIGNATURE))
        return true
    }
}

/** Removes an honest intermediate ([target]) from the presented chain; does not apply at depth 0. */
@RevoktTestingApi
public data class DropIntermediate(
    public val target: Int = 0,
) : WorldMutation {
    override fun applyTo(model: WorldModel): Boolean {
        if (model.depth == 0) return false
        val i = model.honestPath[1 + target.mod(model.depth)]
        return model.presented.removeAll { it == i }
    }
}

/**
 * `Recover(child)`: a fresh key that verifies an honest leaf or intermediate ([child]), in a certificate whose subject
 * is the child's issuer name (so it is a related candidate). With [certifiedBy] the certificate is issued by that
 * anchor (`CertifiedBy(anchor)`, an attacker-owned sub-CA under a real anchor, selected modulo the snapshot); otherwise
 * it names a fresh attacker issuer and carries a signature no key verifies.
 */
@RevoktTestingApi
public data class Recover(
    public val child: Int = 0,
    public val certifiedBy: Int? = null,
) : AttackerMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val c = model.honestChildren.pick(child)
        val key = model.recover(c)
        val anchor = certifiedBy?.let { model.anchors.pick(it) }
        model.insertAfterLeaf(model.issue(c.issuer, anchor?.subject ?: model.freshName("Attacker"), key, anchor?.key))
        return true
    }
}

/**
 * `Recover(child)` under an end-entity certificate (#225): a fresh key that verifies an honest leaf or intermediate
 * ([child]), in a certificate that the anchor [certifiedBy] (modulo the snapshot) issued without basicConstraints `cA`.
 * It is named like the child's issuer, a related candidate, or with [unrelated] a fresh attacker name, which no walker
 * offers as a candidate (#226 removed the unrelated loop). Anyone can obtain an end-entity certificate under a real
 * anchor, so the key is never a leaf-issuer key: the result is unchanged.
 */
@RevoktTestingApi
public data class EndEntityIssuer(
    public val child: Int = 0,
    public val certifiedBy: Int = 0,
    public val unrelated: Boolean = false,
) : AttackerMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val c = model.honestChildren.pick(child)
        val key = model.recover(c)
        val anchor = model.anchors.pick(certifiedBy)
        val subject = if (unrelated) model.freshName("Attacker end entity") else c.issuer
        model.insertAfterLeaf(model.issue(subject, anchor.subject, key, anchor.key, ca = false))
        return true
    }
}

/**
 * A decoy carrying an honest issuer's ([target], an intermediate or the honest anchor) subject and key, its issuer name
 * the honest anchor's, under a signature no key verifies (walker fixture (k)): it verifies the child and is a dead end.
 */
@RevoktTestingApi
public data class SameKeyDecoy(
    public val target: Int = 0,
) : AttackerMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val t = model.honestIssuers.pick(target)
        model.insertAfterLeaf(model.issue(t.subject, model.honestPath.last().subject, t.key, null))
        return true
    }
}

/**
 * A cross-certificate of an honest issuer ([target]: its subject and key) issued by a retired root that is not in the
 * snapshot (walker fixture (l)); the retired root's self-signed certificate is presented last.
 */
@RevoktTestingApi
public data class CrossCertToNonAnchor(
    public val target: Int = 0,
) : AttackerMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val t = model.honestIssuers.pick(target)
        val key = model.freshKey()
        val name = model.freshName("Retired root")
        val retired = model.issue(name, name, key, key)
        model.insertAfterLeaf(model.issue(t.subject, name, t.key, key))
        model.presented += retired
        return true
    }
}

/**
 * `Stuff(n, related)`: [n] junk certificates, each under a fresh key no link names, so every one is an `INVALID`
 * exploration. [related] gives them the issuer name of an honest leaf or intermediate ([at], the leaf by default) as
 * their subject, so they are related candidates of that node; otherwise each has a fresh, unrelated name.
 */
@RevoktTestingApi
public data class Stuff(
    public val n: Int,
    public val related: Boolean,
    public val at: Int = 0,
) : AttackerMutation {
    init {
        require(n in 0..MAX) { "Stuff(n ≤ $MAX), got $n" }
    }

    override fun applyTo(model: WorldModel): Boolean {
        if (n == 0) return false
        val c = model.honestChildren.pick(at)
        val junk =
            List(n) {
                val subject = if (related) c.issuer else model.freshName("Junk")
                model.issue(subject, model.freshName("Junk issuer"), model.freshKey(), null)
            }
        model.insertAfterLeaf(junk)
        return true
    }

    @RevoktTestingApi
    public companion object {
        public const val MAX: Int = 300
    }
}

/**
 * A self-signed certificate that is not in the snapshot, its subject and issuer the issuer name of an honest leaf or
 * intermediate ([child]), under a recovered key that verifies the child: a walker that took any self-signed
 * certificate for a terminal would gain its key.
 */
@RevoktTestingApi
public data class SelfSignedNonAnchor(
    public val child: Int = 0,
) : AttackerMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val c = model.honestChildren.pick(child)
        val key = model.recover(c)
        model.insertAfterLeaf(model.issue(c.issuer, c.issuer, key, key))
        return true
    }
}

/**
 * An A↔B loop entered from an honest leaf or intermediate ([child]): A carries a recovered key that verifies the child
 * and the child's issuer name, and is signed by B; B is signed by A and names the child's issuer as its issuer.
 */
@RevoktTestingApi
public data class Loop(
    public val child: Int = 0,
) : AttackerMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val c = model.honestChildren.pick(child)
        val a = model.recover(c)
        val b = model.freshKey()
        val bName = model.freshName("Loop")
        model.insertAfterLeaf(model.issue(c.issuer, bName, a, b), model.issue(bName, c.issuer, b, a))
        return true
    }
}

/** Shuffles every presented certificate after the leaf (Fisher–Yates over [SplitMix64] from [seed]); the leaf stays. */
@RevoktTestingApi
public data class Permute(
    public val seed: Long,
) : AttackerMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val tail = model.presented.subList(1, model.presented.size)
        val shuffled = SplitMix64(seed).shuffled(tail)
        if (shuffled == tail) return false
        tail.clear()
        tail.addAll(shuffled)
        return true
    }
}

/**
 * Presents an exact-byte copy of a presented certificate ([source]) again, at position 1 + [position] modulo the
 * chain's size (never in the leaf's place).
 */
@RevoktTestingApi
public data class Duplicate(
    public val source: Int = 0,
    public val position: Int = 0,
) : AttackerMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val c = model.presented.pick(source)
        model.presented.add(1 + position.mod(model.presented.size), c)
        return true
    }
}

/**
 * `DepthPad`: a dead-end branch of [length] junk certificates off the honest path, which it never lengthens. The first
 * carries a recovered key that verifies an honest leaf or intermediate ([at]) and that node's issuer name, so walkers
 * descend into it; each is signed by the next, and the last is self-signed and not in the snapshot. A branch longer
 * than `MAX_DEPTH` is also a depth dead end.
 */
@RevoktTestingApi
public data class DepthPad(
    public val at: Int = 0,
    public val length: Int = ReferenceWalker.MAX_DEPTH + 1,
) : AttackerMutation {
    init {
        require(length in 1..MAX) { "DepthPad length in 1..$MAX, got $length" }
    }

    override fun applyTo(model: WorldModel): Boolean {
        val c = model.honestChildren.pick(at)
        val keys = List(length) { if (it == 0) model.recover(c) else model.freshKey() }
        val subjects = List(length) { if (it == 0) c.issuer else model.freshName("Pad") }
        val pad =
            List(length) {
                val last = it == length - 1
                model.issue(subjects[it], subjects[if (last) it else it + 1], keys[it], keys[if (last) it else it + 1])
            }
        model.insertAfterLeaf(pad)
        return true
    }

    @RevoktTestingApi
    public companion object {
        public const val MAX: Int = 32
    }
}

/**
 * Re-encodes the outer `signatureAlgorithm` header of an honest leaf or intermediate the server presents ([target])
 * with a long-form length, which the signature does not cover: the copy still verifies wherever the certificate did,
 * and is not strict DER (spec §9.2). With [replace] it takes the certificate's place in the presented chain, as a
 * network attacker can rewrite it; otherwise it is presented in addition, right after the leaf. Applies only where an
 * honest leaf or intermediate is presented.
 */
@RevoktTestingApi
public data class ReEncode(
    public val target: Int = 0,
    public val replace: Boolean = false,
) : AttackerMutation {
    override fun applyTo(model: WorldModel): Boolean {
        val candidates = model.honestChildren.filter { it in model.presented }
        if (candidates.isEmpty()) return false
        model.reEncode(candidates.pick(target), replace)
        return true
    }
}

/**
 * `Preload(child, retired)` (spec §9.1, from 0.4, B149): the honest intermediate above an honest leaf or intermediate
 * ([child], so one of the intermediates, selected modulo the depth) leaves the presented chain for the preload set.
 * With [retired] the preload set gets instead a certificate of that intermediate's name and key issued by a fresh root
 * in neither the snapshot nor the preload, which replaces the honest one everywhere, so the only path ends at a
 * `PRELOAD` terminal. Does not apply at depth 0, where the only certificate above the leaf is the anchor. Mozilla signs
 * the preload set, so this is a world mutation; no attacker mutation touches the set.
 */
@RevoktTestingApi
public data class Preload(
    public val child: Int = 0,
    public val retired: Boolean = false,
) : WorldMutation {
    override fun applyTo(model: WorldModel): Boolean {
        if (model.depth == 0) return false
        val above = model.honestPath[1 + child.mod(model.depth)]
        val moved =
            if (retired) {
                model.issue(above.subject, model.freshName("Retired root"), above.key, model.freshKey()).also {
                    model.replace(above, it)
                }
            } else {
                above
            }
        model.presented.removeAll { it == moved }
        if (moved !in model.preload) model.preload += moved
        return true
    }
}
