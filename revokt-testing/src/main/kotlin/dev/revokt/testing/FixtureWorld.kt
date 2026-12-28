// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktTestingApi

/** The engine limits the recorded rows are written against (spec §5.1 Limits); revokt's own are internal. */
internal object FixtureLimits {
    const val MAX_EXPLORED: Int = 256
}

/** Algorithm OIDs the rows name besides [SymOids]: RSA and ECDSA keys and signatures (RFC 4055, RFC 5758). */
@RevoktTestingApi
public object FixtureOids {
    public const val SHA256_RSA: String = "1.2.840.113549.1.1.11"
    public const val ECDSA_SHA256: String = "1.2.840.10045.4.3.2"
    public const val RSA_KEY: String = "1.2.840.113549.1.1.1"
    public const val EC_KEY: String = "1.2.840.10045.2.1"
    public const val P256: String = "1.2.840.10045.3.1.7"
}

/**
 * A v3 certificate assembled from replaceable parts, as revokt-engine's parser tests build theirs: the same defaults,
 * so the rows' bytes, hashes and candidate orders are the ones the table was written against.
 */
internal class CertTemplate(
    private val serial: ByteArray,
    private val tbsSignature: ByteArray,
    private val issuer: ByteArray,
    private val validity: ByteArray,
    private val subject: ByteArray,
    private val spki: ByteArray,
    private val extensions: List<ByteArray>,
    private val outerAlgorithm: ByteArray,
    private val signature: ByteArray,
) {
    val tbs: ByteArray =
        DerWriter.seq(
            DerWriter.tlv(0xa0, DerWriter.tlv(Der.INTEGER, DerWriter.bytes(2))),
            serial,
            tbsSignature,
            issuer,
            validity,
            subject,
            spki,
            if (extensions.isEmpty()) ByteArray(0) else DerWriter.tlv(0xa3, DerWriter.seq(extensions)),
        )

    val der: ByteArray = DerWriter.seq(tbs, outerAlgorithm, signature)

    companion object {
        /** The parser tests' default `Validity`: 2026-10-22T13:45:30Z to 2050-01-01T00:00:00Z. */
        val VALIDITY: ByteArray =
            DerWriter.seq(
                DerWriter.tlv(0x17, DerWriter.ascii("261022134530Z")),
                DerWriter.tlv(0x18, DerWriter.ascii("20500101000000Z")),
            )
    }
}

/** One certificate of a [FixtureWorld]: its [label] (for messages), DER, TBS, raw subject name and key. */
@RevoktTestingApi
public class FixtureCert internal constructor(
    public val label: String,
    public val der: ByteArray,
    public val tbs: ByteArray,
    public val subject: ByteArray,
    public val key: SymKey,
) {
    /** The lowercase-hex SHA-256 of [der]. */
    public val bytesHashHex: String = sha256(der).hex()

    /** The lowercase-hex SHA-256 of [key]'s SPKI. */
    public val keyHashHex: String get() = key.hex

    override fun toString(): String = label
}

/**
 * The certificates and verifier links of one walker fixture (spec §9 walker schema), built from the §9.1 generator's
 * primitives: [SymKey] keys, and links the [SymVerifier] answers `VERIFIED` for. Every certificate is a v3
 * certificate whose fields the fixture chooses; a certificate is linked to its [cert] `signer`, and [verifies] adds a
 * link for any other key (an ECDSA-recovered or RSA duplicate-signature key, §9.1).
 */
@RevoktTestingApi
public class FixtureWorld {
    private var serials = 0
    private var keys = 0
    private val links = LinkedHashSet<Pair<CertId, KeyId>>()
    private val labels = HashMap<String, String>()

    /** The `Validity` of the certificates [cert] issues; [withValidity] changes it for a block (a §9.2 K6 failure). */
    private var validity: ByteArray = CertTemplate.VALIDITY

    /** [block]'s certificates carry [v] as their `Validity`. */
    public fun <T> withValidity(
        v: ByteArray,
        block: () -> T,
    ): T {
        val before = validity
        validity = v
        try {
            return block()
        } finally {
            validity = before
        }
    }

    /** The links so far, copied: a fixture built now does not see links added later. */
    public val ok: Set<Pair<CertId, KeyId>> get() = links.toSet()

    /** The labels so far, by the lowercase-hex SHA-256 of each certificate's DER, copied. */
    public val labelsByHash: Map<String, String> get() = labels.toMap()

    public fun key(
        keyOid: String = SymOids.KEY,
        curveOid: String? = null,
    ): SymKey = SymKey(SEED, keys++, keyOid, curveOid)

    /**
     * A leaf's key: `id-Ed25519`, which §9.2's keyability profile (K7) admits, so decision step 3 queries the leaf
     * rather than cutting it as `PRODUCER_UNKEYABLE`. It takes the next ordinal, as [key] does. A certificate under it
     * is an end entity: [cert] writes no basicConstraints.
     */
    public fun leafKey(): SymKey = key(SymOids.ED25519)

    /** A one-RDN name `CN=[cn]`, its value under the string [tag] (UTF8String by default). */
    public fun name(
        cn: String,
        tag: Int = UTF8_STRING,
    ): ByteArray =
        DerWriter.seq(
            DerWriter.tlv(Der.SET, DerWriter.seq(DerWriter.oid("2.5.4.3"), DerWriter.tlv(tag, DerWriter.ascii(cn)))),
        )

    /**
     * A certificate. [signer] is the key whose link verifies it (null: a signature no key verifies); the outer
     * `signatureAlgorithm` is the TBS one ([withOuterAlgorithm] changes it); [extensions] are [ski] and [aki] TLVs; the
     * `Validity` is [validity]'s. Each call takes a fresh serial, so two calls never give the same bytes.
     *
     * A certificate is a CA, with a critical basicConstraints `cA = TRUE` ahead of [extensions], unless its [key] is a
     * [leafKey], which makes it an end entity with [extensions] alone. An issuer must be a CA (#225), and an attacker
     * sets the bit on its own certificates for free.
     */
    public fun cert(
        label: String,
        subject: ByteArray,
        issuer: ByteArray,
        key: SymKey = key(),
        signer: SymKey? = null,
        sigOid: String = SymOids.SIGNATURE,
        extensions: List<ByteArray> = emptyList(),
    ): FixtureCert {
        val basic = if (key.keyOid != SymOids.ED25519) listOf(DerWriter.basicConstraints(ca = true)) else emptyList()
        return issue(label, subject, issuer, key, key.spki, signer, sigOid, basic + extensions)
    }

    /**
     * An end entity named [subject] whose public key is [spki] as it stands, for a real key, which nothing here
     * verifies with; the certificate's [FixtureCert.key] is a placeholder.
     */
    public fun endEntity(
        label: String,
        subject: ByteArray,
        issuer: ByteArray,
        spki: ByteArray,
        signer: SymKey? = null,
    ): FixtureCert = issue(label, subject, issuer, key(), spki, signer, SymOids.SIGNATURE, emptyList())

    @Suppress("LongParameterList") // One certificate's fields.
    private fun issue(
        label: String,
        subject: ByteArray,
        issuer: ByteArray,
        key: SymKey,
        spki: ByteArray,
        signer: SymKey?,
        sigOid: String,
        extensions: List<ByteArray>,
    ): FixtureCert {
        val serial = ++serials
        val t =
            CertTemplate(
                serial = DerWriter.tlv(Der.INTEGER, DerWriter.bytes(0x01, serial shr 8 and 0xff, serial and 0xff)),
                tbsSignature = DerWriter.seq(DerWriter.oid(sigOid)),
                issuer = issuer,
                validity = validity,
                subject = subject,
                spki = spki,
                extensions = extensions,
                outerAlgorithm = DerWriter.seq(DerWriter.oid(sigOid)),
                signature = DerWriter.tlv(Der.BIT_STRING, DerWriter.bytes(0x00, serial and 0xff)),
            )
        val c = FixtureCert(label, t.der, t.tbs, subject, key)
        labels[c.bytesHashHex] = label
        signer?.let { verifies(c, it) }
        return c
    }

    /** [c] with the outer `signatureAlgorithm` TLV [outer]: the same TBS, so the same links. */
    public fun withOuterAlgorithm(
        c: FixtureCert,
        outer: ByteArray,
    ): FixtureCert {
        val der = DerWriter.seq(c.tbs, outer, DerWriter.tlv(Der.BIT_STRING, DerWriter.bytes(0x00, 0x01)))
        return FixtureCert(c.label, der, c.tbs, c.subject, c.key).also { labels[it.bytesHashHex] = c.label }
    }

    /** A self-signed root named [cn]. */
    public fun root(
        label: String,
        cn: String,
        key: SymKey = key(),
        sigOid: String = SymOids.SIGNATURE,
    ): FixtureCert = name(cn).let { cert(label, it, it, key, signer = key, sigOid = sigOid) }

    /** [key] verifies [child]'s signature. */
    public fun verifies(
        child: FixtureCert,
        key: SymKey,
    ) {
        links += CertId.of(child.tbs) to key.id
    }

    /** The fixture label of [bytesHashHex], or its first 8 hex digits for a certificate this world did not issue. */
    public fun label(bytesHashHex: String): String = labels[bytesHashHex] ?: bytesHashHex.take(8)

    /**
     * One recorded row of this world: [presented], [snapshot] and (M2) [preload] as DER, this world's links and
     * labels, and the expected [walk]. [status] and [reason] are the row's `PathStatus` and `PathReason` in the
     * walker-only harness with the fallback disabled; by default the ones [walk] implies ([WalkColumn.statusOf]).
     */
    @Suppress("LongParameterList") // One parameter per column of the §9 walker schema, each but the row defaulted.
    public fun fixture(
        id: String,
        variant: String,
        presented: List<FixtureCert>,
        snapshot: List<FixtureCert>,
        walk: WalkColumn,
        status: PathStatus = WalkColumn.statusOf(walk),
        reason: PathReason? = WalkColumn.reasonOf(walk),
        preload: List<FixtureCert> = emptyList(),
    ): RecordedFixture =
        RecordedFixture(
            id = id,
            variant = variant,
            presented = presented.map { it.der },
            snapshot = snapshot.map { it.der },
            preload = preload.map { it.der },
            links = ok,
            labels = labelsByHash,
            walk = walk.render(),
            pathStatus = status,
            pathReason = reason,
        )

    @RevoktTestingApi
    public companion object {
        public const val SEED: Long = 0x5eed_0121
        public const val UTF8_STRING: Int = 0x0c
        public const val PRINTABLE_STRING: Int = 0x13
        public const val TELETEX_STRING: Int = 0x14

        /** An SKI extension of [key]: its key identifier. */
        public fun ski(key: SymKey): ByteArray =
            DerWriter.extension(Der.SUBJECT_KEY_IDENTIFIER, DerWriter.tlv(Der.OCTET_STRING, key.keyIdentifier))

        /** An AKI extension with [value], the extension's `AuthorityKeyIdentifier` SEQUENCE. */
        public fun aki(value: ByteArray): ByteArray = DerWriter.extension(Der.AUTHORITY_KEY_IDENTIFIER, value)

        /** An AKI extension value with only the issuer-and-serial form: `[1] GeneralNames`, `[2] serial`. */
        public fun akiIssuerAndSerial(issuer: ByteArray): ByteArray =
            DerWriter.seq(DerWriter.tlv(0xa1, DerWriter.tlv(0xa4, issuer)), DerWriter.tlv(0x82, DerWriter.bytes(1)))
    }
}
