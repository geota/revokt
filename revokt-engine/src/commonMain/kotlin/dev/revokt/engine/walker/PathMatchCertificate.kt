// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.engine.parse.ParsedCertificate
import okio.ByteString
import okio.ByteString.Companion.toByteString

/** The certificate fields the L1/L2 evidence matchers read (onecrl.md and crlset.md). */
internal interface PathMatchCertificate {
    val bytesHash: ByteString
    val spkiHash: ByteString
    val subjectRaw: ByteArray
    val issuerRaw: ByteArray
    val serial: ByteArray
}

/**
 * Detached match keys for a certificate on step 4's verified path, which may not be in the live presented chain
 * or anchor index. No certificate encoding or parse is held; only the exact Name and serial bytes and the two hashes.
 */
internal class PlatformMatchKeys private constructor(
    override val bytesHash: ByteString,
    override val spkiHash: ByteString,
    private val subject: ByteString,
    private val issuer: ByteString,
    private val serialBytes: ByteString,
) : PathMatchCertificate {
    override val subjectRaw: ByteArray get() = subject.toByteArray()
    override val issuerRaw: ByteArray get() = issuer.toByteArray()
    override val serial: ByteArray get() = serialBytes.toByteArray()

    val sizeBytes: Long get() = bytesHash.size.toLong() + spkiHash.size + subject.size + issuer.size + serialBytes.size

    companion object {
        fun of(parsed: ParsedCertificate): PlatformMatchKeys =
            PlatformMatchKeys(
                parsed.der.toByteString().sha256(),
                parsed.rawSpki().toByteString().sha256(),
                parsed.rawSubject().toByteString(),
                parsed.rawIssuer().toByteString(),
                parsed.rawSerial().toByteString(),
            )
    }
}
