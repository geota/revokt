// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.engine.parse.ParsedCertificate
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * The certificate fields the L1/L2 evidence matchers read (onecrl.md and crlset.md): the DER and raw SPKI SHA-256s, and
 * the exact subject and issuer Name TLVs and serial INTEGER content as encoded; and what [mtcPath] reads.
 */
internal interface PathMatchCertificate {
    val bytesHash: ByteString
    val spkiHash: ByteString
    val subjectRaw: ByteArray
    val issuerRaw: ByteArray
    val serial: ByteArray
    val isMtc: Boolean
    val isMtcCa: Boolean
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
) : PathMatchCertificate {
    override val subjectRaw: ByteArray get() = subject.toByteArray()
    override val issuerRaw: ByteArray get() = issuer.toByteArray()
    override val serial: ByteArray get() = serialBytes.toByteArray()

    companion object {
        fun of(parsed: ParsedCertificate): MatchKeys =
            MatchKeys(
                parsed.der.toByteString().sha256(),
                parsed.rawSpki().toByteString().sha256(),
                parsed.rawSubject().toByteString(),
                parsed.rawIssuer().toByteString(),
                parsed.rawSerial().toByteString(),
                isMtc(parsed),
                isMtcCa(parsed),
            )
    }
}
