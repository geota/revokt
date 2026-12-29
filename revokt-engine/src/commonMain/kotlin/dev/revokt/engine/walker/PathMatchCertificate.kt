// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.KeyAlgorithm
import dev.revokt.engine.parse.KeyAlgorithmReader
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.parse.RsaBits
import dev.revokt.engine.parse.Validity
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * The certificate fields the L1/L2 evidence matchers read (onecrl.md and crlset.md): the DER and raw SPKI SHA-256s, and
 * the exact subject and issuer Name TLVs and serial INTEGER content as encoded; and what [mtcPath] reads.
 * [algorithm] is the key's as a distrust condition names it (spec §4.1), null for a key that cannot be read, and [rsaBits]
 * an RSA key's length, null for one that cannot be read, which each use reads anew; [notBefore] and [notAfter] are the
 * validity in epoch milliseconds, whose start a distrust date is held against (§4.2), null for one that cannot be read.
 */
internal interface PathMatchCertificate {
    val bytesHash: ByteString
    val spkiHash: ByteString
    val subjectRaw: ByteArray
    val issuerRaw: ByteArray
    val serial: ByteArray
    val isMtc: Boolean
    val isMtcCa: Boolean
    val algorithm: KeyAlgorithm?
    val rsaBits: Int?
    val notBefore: Long?
    val notAfter: Long?
}

/**
 * The match keys of a certificate that decide parsed for a path but holds no [Cert] for: a step-4 `PLATFORM` path or a
 * validated step-6 fallback path, whose certificates may be neither presented nor anchors. They come from that
 * evaluation's parse and live as long as its decision.
 */
internal class MatchKeys private constructor(
    override val bytesHash: ByteString,
    override val spkiHash: ByteString,
    private val subject: ByteString,
    private val issuer: ByteString,
    private val serialBytes: ByteString,
    override val isMtc: Boolean,
    override val isMtcCa: Boolean,
    private val validity: Validity,
    private val spki: ByteArray,
) : PathMatchCertificate {
    /** Read on first use, which only a policy with a condition makes. */
    override val algorithm: KeyAlgorithm? by lazy(LazyThreadSafetyMode.NONE) { KeyAlgorithmReader.read(spki) }
    override val rsaBits: Int? get() = RsaBits.read(spki)
    override val notBefore: Long? get() = validity.notBeforeMillis
    override val notAfter: Long? get() = validity.notAfterMillis

    override val subjectRaw: ByteArray get() = subject.toByteArray()
    override val issuerRaw: ByteArray get() = issuer.toByteArray()
    override val serial: ByteArray get() = serialBytes.toByteArray()

    companion object {
        fun of(parsed: ParsedCertificate): MatchKeys {
            val spki = parsed.rawSpki()
            return MatchKeys(
                parsed.der.toByteString().sha256(),
                spki.toByteString().sha256(),
                parsed.rawSubject().toByteString(),
                parsed.rawIssuer().toByteString(),
                parsed.rawSerial().toByteString(),
                isMtc(parsed),
                isMtcCa(parsed),
                parsed.tbs.validity,
                spki,
            )
        }
    }
}
