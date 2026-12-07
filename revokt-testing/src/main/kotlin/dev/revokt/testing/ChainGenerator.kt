// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.RevoktTestingApi
import java.math.BigInteger

/**
 * The private-arc OIDs of the §9.1 generator (under the test arc `1.3.6.1.4.1.99999` the parser tests already use).
 * [KEY] and [SIGNATURE] are the symbolic key and signature algorithms; the `UNSUPPORTED_*` OIDs are every world's
 * [World.unsupported], one per position the startup probe matches ([SymVerifier]).
 */
@RevoktTestingApi
public object SymOids {
    public const val KEY: String = "1.3.6.1.4.1.99999.91.1"
    public const val SIGNATURE: String = "1.3.6.1.4.1.99999.91.2"
    public const val UNSUPPORTED_KEY: String = "1.3.6.1.4.1.99999.91.11"
    public const val UNSUPPORTED_SIGNATURE: String = "1.3.6.1.4.1.99999.91.12"
    public const val UNSUPPORTED_CURVE: String = "1.3.6.1.4.1.99999.91.13"

    /** `id-Ed25519` (RFC 8410), the leaf's key: §9.2's keyability profile (K7) admits it, so a leaf is queryable. */
    public const val ED25519: String = "1.3.101.112"

    public val UNSUPPORTED: Set<String> = setOf(UNSUPPORTED_KEY, UNSUPPORTED_SIGNATURE, UNSUPPORTED_CURVE)
}

/**
 * A symbolic key: its SPKI is [keyOid] (with [curveOid] as the parameters when set) and a BIT STRING holding the key's
 * identity, the world seed and the key's [ordinal] (spec §9.1: the generator writes the key id into the SPKI BIT
 * STRING), so distinct keys have distinct SPKIs and `KeyId = SHA-256(spki)` tells them apart. A [SymOids.ED25519] key
 * holds 32 octets instead, SHA-256 of that identity, with absent parameters: a well-formed RFC 8410 SPKI; an
 * `rsaEncryption` key a DER `RSAPublicKey` around it, so the SPKI is strict DER (spec §9.2).
 */
@RevoktTestingApi
public data class SymKey(
    public val worldSeed: Long,
    public val ordinal: Int,
    public val keyOid: String = SymOids.KEY,
    public val curveOid: String? = null,
) {
    public val spki: ByteArray by lazy {
        val seedOctets = ByteArray(8) { (worldSeed ushr (56 - 8 * it)).toByte() }
        val identity = seedOctets + ByteArray(4) { (ordinal ushr (24 - 8 * it)).toByte() }
        val bits =
            when (keyOid) {
                SymOids.ED25519 -> sha256(identity)

                // An rsaEncryption key holds a DER RSAPublicKey (spec §9.2 strict DER, KEY): n is 01 ‖ identity, so it is
                // positive and minimal, and e is 65537.
                RSA_ENCRYPTION -> rsaPublicKey(identity)

                else -> identity
            }
        DerWriter.seq(
            DerWriter.seq(DerWriter.oid(keyOid), curveOid?.let { DerWriter.oid(it) } ?: ByteArray(0)),
            DerWriter.tlv(0x03, byteArrayOf(0) + bits),
        )
    }

    public val id: KeyId get() = KeyId.of(spki)

    /** The SKI value: the first 20 octets of SHA-256(spki). */
    public val keyIdentifier: ByteArray get() = id.bytes().copyOf(20)

    /** Lowercase hex SHA-256 of the SPKI, the reference walker's leaf-issuer key form. */
    public val hex: String get() = id.hex
}

/** A one-RDN name `CN=[cn]`, its value a UTF8String, or a PrintableString when [printable] (§9.1 `NameEncoding`). */
@RevoktTestingApi
public data class SymName(
    public val cn: String,
    public val printable: Boolean = false,
) {
    public fun der(): ByteArray {
        val value = DerWriter.tlv(if (printable) 0x13 else 0x0c, DerWriter.ascii(cn))
        return DerWriter.seq(DerWriter.tlv(0x31, DerWriter.seq(DerWriter.oid("2.5.4.3"), value)))
    }
}

/**
 * One certificate of a world. It is signed by [signer] (its `(CertId, KeyId)` link is in [World.ok]), or carries a
 * signature no key verifies when [signer] is null. [sigOid] is the TBS and outer signature OID; [outerNullParameters]
 * writes NULL parameters in the outer `signatureAlgorithm` only (`AlgMismatch`), and [outerLongLength] writes its
 * header with a long-form length (`ReEncode`): the signature covers neither, and neither is strict DER (spec §9.2). With [keyIdentifiers] it carries an
 * SKI of [key] and, unless self-signed or unsigned, an AKI keyIdentifier of [signer]. With [ca] (every certificate
 * but the leaf) it carries a critical basicConstraints `cA = TRUE` first.
 */
@RevoktTestingApi
public data class CertSpec(
    public val serial: Int,
    public val subject: SymName,
    public val issuer: SymName,
    public val key: SymKey,
    public val signer: SymKey?,
    public val keyIdentifiers: Boolean,
    public val sigOid: String = SymOids.SIGNATURE,
    public val outerNullParameters: Boolean = false,
    public val ca: Boolean = true,
    public val outerLongLength: Boolean = false,
) {
    public val tbs: ByteArray by lazy {
        val extensions =
            listOfNotNull(DerWriter.basicConstraints(ca = true).takeIf { ca }) +
                if (!keyIdentifiers) {
                    emptyList()
                } else {
                    listOfNotNull(
                        DerWriter.extension(Der.SUBJECT_KEY_IDENTIFIER, DerWriter.tlv(0x04, key.keyIdentifier)),
                        signer?.takeIf { it != key }?.let {
                            DerWriter.extension(
                                Der.AUTHORITY_KEY_IDENTIFIER,
                                DerWriter.seq(DerWriter.tlv(0x80, it.keyIdentifier)),
                            )
                        },
                    )
                }
        DerWriter.seq(
            DerWriter.tlv(0xa0, DerWriter.tlv(0x02, DerWriter.bytes(2))),
            DerWriter.tlv(0x02, BigInteger.valueOf(serial.toLong()).toByteArray()),
            DerWriter.seq(DerWriter.oid(sigOid)),
            issuer.der(),
            DerWriter.seq(
                DerWriter.tlv(0x17, DerWriter.ascii("260101000000Z")),
                DerWriter.tlv(0x17, DerWriter.ascii("360101000000Z")),
            ),
            subject.der(),
            key.spki,
            if (extensions.isEmpty()) ByteArray(0) else DerWriter.tlv(0xa3, DerWriter.seq(extensions)),
        )
    }

    public val der: ByteArray by lazy {
        val signature = sha256(tbs + (signer?.spki ?: ByteArray(0)))
        val algorithm = DerWriter.oid(sigOid) + if (outerNullParameters) DerWriter.bytes(0x05, 0x00) else ByteArray(0)
        DerWriter.seq(
            tbs,
            if (outerLongLength) {
                DerWriter.bytes(0x30, 0x81, algorithm.size) + algorithm
            } else {
                DerWriter.seq(algorithm)
            },
            DerWriter.tlv(0x03, byteArrayOf(0) + signature),
        )
    }

    public val id: CertId get() = CertId.of(tbs)
}

/**
 * A rendered world: the [presented] chain (leaf first), the anchor snapshot ([anchors]), the verifier's [ok] links and
 * [unsupported] OIDs, and the honest answer: [honestKey], the lowercase-hex SPKI hash of the honest leaf issuer.
 * [recoveredKeys] lists, in applied order (world mutations first), the key each recovered-key mutation added to [ok];
 * [mutations] lists the mutations that changed the world, in the same order; [certificates] is every distinct
 * certificate the world issued, presented or not, and [specs] the same certificates as the model built them.
 * [preload] (from 0.4, spec §7.4) is the preload set the walk's candidate index holds, empty unless a [Preload]
 * mutation filled it.
 */
@RevoktTestingApi
@Suppress("LongParameterList") // One parameter per part of a rendered world.
public class World(
    public val depth: Int,
    public val presented: List<ByteArray>,
    public val anchors: List<ByteArray>,
    public val ok: Set<Pair<CertId, KeyId>>,
    public val honestKey: String,
    public val honestAnchor: Int,
    public val recoveredKeys: List<String>,
    public val specs: List<CertSpec>,
    public val mutations: List<Mutation>,
    public val preload: List<ByteArray> = emptyList(),
) {
    public val certificates: List<ByteArray> get() = specs.map { it.der }

    /** The probe's OIDs, the same in every world. */
    public val unsupported: Set<String> get() = SymOids.UNSUPPORTED

    public fun verifier(): SymVerifier = SymVerifier(ok, unsupported)
}

/**
 * The world a §9.1 generator run builds and its mutations transform. [honestPath] is leaf, intermediates, honest
 * anchor; [presented] is what the server sends, leaf first; [anchors] is the snapshot; [preload] is Mozilla's preload
 * set, which only the [Preload] world mutation fills and no attacker mutation touches. Mutations replace certificates
 * (a re-issued certificate keeps its key and signer, so its issuer re-signs it), insert attacker certificates and add
 * recovered links; [render] turns the model into DER and links.
 */
@RevoktTestingApi
public class WorldModel(
    public val seed: Long,
    public val keyIdentifiers: Boolean,
) {
    public val anchors: MutableList<CertSpec> = ArrayList()
    public val honestPath: MutableList<CertSpec> = ArrayList()
    public val presented: MutableList<CertSpec> = ArrayList()
    public val preload: MutableList<CertSpec> = ArrayList()
    public var honestAnchor: Int = 0
    private val issued = ArrayList<CertSpec>()
    private val recovered = ArrayList<Pair<CertSpec, SymKey>>()
    private val applied = ArrayList<Mutation>()
    private var keys = 0
    private var serials = 0
    private var names = 0

    /** The honest certificates whose own signature a mutation may touch: the leaf and the intermediates. */
    public val honestChildren: List<CertSpec> get() = honestPath.dropLast(1)

    /** The honest issuers: the intermediates and the honest anchor. */
    public val honestIssuers: List<CertSpec> get() = honestPath.drop(1)

    public val depth: Int get() = honestPath.size - 2

    public fun freshKey(
        keyOid: String = SymOids.KEY,
        curveOid: String? = null,
    ): SymKey = SymKey(seed, keys++, keyOid, curveOid)

    public fun freshName(prefix: String): SymName = SymName("$prefix ${names++}")

    /** A new certificate, recorded so its link is in [World.ok] whether or not it is presented. */
    public fun issue(
        subject: SymName,
        issuer: SymName,
        key: SymKey,
        signer: SymKey?,
        sigOid: String = SymOids.SIGNATURE,
        ca: Boolean = true,
    ): CertSpec =
        CertSpec(++serials, subject, issuer, key, signer, keyIdentifiers, sigOid, ca = ca).also { issued += it }

    /**
     * Replaces every occurrence of [old] by [new] (a re-issue: same serial, key and signer). A key recovered for [old]
     * is recovered for [new] too: the mutation models a world in which the attacker recovered it from that signature.
     */
    public fun replace(
        old: CertSpec,
        new: CertSpec,
    ) {
        issued += new
        for (list in listOf(anchors, honestPath, presented, preload)) list.replaceAll { if (it == old) new else it }
        recovered.replaceAll { (child, key) -> (if (child == old) new else child) to key }
    }

    /** Inserts [specs] right after the leaf, in order, ahead of every honest issuer the server sends. */
    public fun insertAfterLeaf(vararg specs: CertSpec) {
        insertAfterLeaf(specs.toList())
    }

    /** Inserts [specs] right after the leaf, in order, ahead of every honest issuer the server sends. */
    public fun insertAfterLeaf(specs: List<CertSpec>) {
        presented.addAll(1, specs)
    }

    /**
     * Presents [c] again with its outer `signatureAlgorithm` header in long form (`ReEncode`): in [c]'s place with
     * [replace], else right after the leaf. The copy is one of the world's certificates, its link [c]'s.
     */
    internal fun reEncode(
        c: CertSpec,
        replace: Boolean,
    ) {
        val copy = c.copy(outerLongLength = true)
        issued += copy
        if (replace) presented[presented.indexOf(c)] = copy else insertAfterLeaf(copy)
    }

    /** A fresh key that verifies [child]'s signature (an ECDSA-recovered or RSA duplicate-signature key). */
    public fun recover(child: CertSpec): SymKey = freshKey().also { recovered += child to it }

    /** Applies [m]; it is listed in [World.mutations] only when it changed the world. */
    public fun apply(m: Mutation) {
        if (m.applyTo(this)) applied += m
    }

    public fun render(): World {
        val ok = LinkedHashSet<Pair<CertId, KeyId>>()
        for (spec in issued) spec.signer?.let { ok += spec.id to it.id }
        for ((spec, key) in recovered) ok += spec.id to key.id
        return World(
            depth = depth,
            presented = presented.map { it.der },
            anchors = anchors.map { it.der },
            ok = ok,
            honestKey = honestPath[1].key.hex,
            honestAnchor = honestAnchor,
            recoveredKeys = recovered.map { it.second.hex },
            specs = issued.distinct(),
            mutations = applied.toList(),
            preload = preload.map { it.der },
        )
    }
}

/**
 * The §9.1 chain generator. [honest] builds an honest world from a seed:
 * - 1–200 anchors with distinct names. Of the anchors other than the honest one, about one in six has an unsupported
 *   key OID and one in six an unsupported curve OID, so the probe rejects every link through it; one in twelve has
 *   only an unsupported self-signature OID, which never matters (an anchor's self-signature is never verified) and
 *   stands for the SHA-1 self-signed roots of real stores.
 * - A chain of depth 0–9 (the number of intermediates) under the honest anchor. Intermediates and anchors carry
 *   [SymOids.KEY] keys; the leaf, whose key signs nothing, carries an [SymOids.ED25519] key, so it passes §9.2's
 *   keyability profile and the engine queries it (spec §9.1's private-arc key OID is for the keys that sign).
 * - Certificates with or without SKI/AKI (one choice per world).
 * - The honest anchor itself presented in a quarter of the worlds, and in another quarter a cross-certificate of it
 *   issued by another supported snapshot root (cross-signs are only ever between snapshot roots).
 *
 * [generate] applies the world mutations first and then the attacker mutations, each group in list order (spec §9.1:
 * an honest world, then world mutations, then attacker mutations). So a recovered certificate always copies its
 * child's issuer bytes as presented and is raw-related to it; one related only by canonical name (a child re-encoded
 * after the recovery) is no longer generated. A world is a function of the seed and the mutation list alone: every
 * choice comes from [SplitMix64], a fixed algorithm, never from `kotlin.random`.
 */
@RevoktTestingApi
public object ChainGenerator {
    public const val MAX_ANCHORS: Int = 200
    public const val MAX_GENERATED_DEPTH: Int = 9

    /** The first anchor kind with every OID supported; kinds below it are the unsupported anchors. */
    private const val SUPPORTED = 5

    /**
     * An honest world for [seed]. [depth] and [anchors] override the seed's choices (a test can ask for a chain deeper
     * than [MAX_GENERATED_DEPTH]); the rest of the world still comes from the seed.
     */
    public fun honest(
        seed: Long,
        depth: Int? = null,
        anchors: Int? = null,
    ): WorldModel {
        val rng = SplitMix64(seed)
        val anchorCount = anchors ?: rng.nextInt(1, MAX_ANCHORS + 1)
        val chainDepth = depth ?: rng.nextInt(0, MAX_GENERATED_DEPTH + 1)
        require(anchorCount >= 1) { "a world has at least one anchor" }
        require(chainDepth >= 0) { "depth is the number of intermediates" }
        val model = WorldModel(seed, keyIdentifiers = rng.nextBoolean())
        val honestIndex = rng.nextInt(anchorCount)
        val supported = ArrayList<Int>()
        for (i in 0 until anchorCount) {
            val kind = if (i == honestIndex) SUPPORTED else rng.nextInt(12)
            val key =
                when (kind) {
                    0, 1 -> model.freshKey(keyOid = SymOids.UNSUPPORTED_KEY)
                    2, 3 -> model.freshKey(curveOid = SymOids.UNSUPPORTED_CURVE)
                    else -> model.freshKey()
                }
            val sigOid = if (kind == 4) SymOids.UNSUPPORTED_SIGNATURE else SymOids.SIGNATURE
            if (kind >= SUPPORTED) supported += i
            val name = model.freshName("Root")
            model.anchors += model.issue(name, name, key, key, sigOid)
        }
        model.honestAnchor = honestIndex
        val root = model.anchors[honestIndex]
        val path = ArrayList<CertSpec>()
        var parent = root
        repeat(chainDepth) {
            val key = model.freshKey()
            parent = model.issue(model.freshName("Intermediate"), parent.subject, key, parent.key)
            path.add(0, parent)
        }
        val leaf =
            model.issue(
                SymName("leaf.example"),
                parent.subject,
                model.freshKey(SymOids.ED25519),
                parent.key,
                ca = false,
            )
        model.honestPath += listOf(leaf) + path + root
        model.presented += listOf(leaf) + path
        when (rng.nextInt(4)) {
            0 -> {
                model.presented += root
            }

            1 -> {
                supported.filter { it != honestIndex }.takeIf { it.isNotEmpty() }?.let { others ->
                    val by = model.anchors[others[rng.nextInt(others.size)]]
                    model.presented += model.issue(root.subject, by.subject, root.key, by.key)
                }
            }
        }
        return model
    }

    /** The honest world for [seed] with [mutations] applied, world mutations first, rendered. */
    public fun generate(
        seed: Long,
        mutations: List<Mutation> = emptyList(),
        depth: Int? = null,
        anchors: Int? = null,
    ): World {
        val model = honest(seed, depth, anchors)
        mutations.sortedBy { it !is WorldMutation }.forEach { model.apply(it) }
        return model.render()
    }
}

/**
 * SplitMix64 (Steele, Lea and Flood, 2014): the generator's only source of choices, written out so a seed names the
 * same world on every Kotlin and JDK version (`kotlin.random`'s algorithms are not part of its contract).
 */
@RevoktTestingApi
public class SplitMix64(
    seed: Long,
) {
    private var state = seed

    public fun nextLong(): Long {
        state += -0x61c8864680b583ebL
        var z = state
        z = (z xor (z ushr 30)) * -0x40a7b892e31b1a47L
        z = (z xor (z ushr 27)) * -0x6b2fb644ecceee15L
        return z xor (z ushr 31)
    }

    /** A value in `[0, bound)`; the modulo bias is far below anything a test can observe. */
    public fun nextInt(bound: Int): Int {
        require(bound > 0) { "bound must be positive" }
        return (nextLong() ushr 1).rem(bound.toLong()).toInt()
    }

    public fun nextInt(
        from: Int,
        until: Int,
    ): Int = from + nextInt(until - from)

    public fun nextInt(): Int = (nextLong() ushr 32).toInt()

    public fun nextBoolean(): Boolean = nextLong() < 0

    /** [list] in a Fisher–Yates order drawn from this generator. */
    public fun <T> shuffled(list: List<T>): List<T> {
        val out = list.toMutableList()
        for (i in out.lastIndex downTo 1) {
            val j = nextInt(i + 1)
            out[i] = out[j].also { out[j] = out[i] }
        }
        return out
    }
}

/** The `rsaEncryption` key OID (1.2.840.113549.1.1.1). */
private const val RSA_ENCRYPTION = "1.2.840.113549.1.1.1"

/** A DER `RSAPublicKey` whose modulus is 01 ‖ [identity] (positive and minimal) and whose exponent is 65537. */
private fun rsaPublicKey(identity: ByteArray): ByteArray =
    DerWriter.seq(DerWriter.tlv(0x02, byteArrayOf(1) + identity), DerWriter.tlv(0x02, byteArrayOf(1, 0, 1)))
