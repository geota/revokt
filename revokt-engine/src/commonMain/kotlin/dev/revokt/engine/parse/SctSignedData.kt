// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import okio.Buffer
import okio.ByteString

/**
 * The exact bytes a log signed for an SCT (spec §5.6; RFC 6962 §3.2 `digitally-signed struct`): version 0, signature type
 * 0 (`certificate_timestamp`), the timestamp, the entry, and the SCT's extensions.
 */
internal object SctSignedData {
    private const val X509_ENTRY = 0
    private const val PRECERT_ENTRY = 1
    private const val SHA256_BYTES = 32

    /** For an SCT from the TLS extension: the entry is [leaf]'s DER. */
    fun tls(
        sct: SignedSct,
        leaf: ParsedCertificate,
    ): ByteArray = signed(sct, X509_ENTRY) { u24Prefixed(leaf.der) }

    /** For an embedded SCT: the entry is [issuerSpkiHash], the SHA-256 of the issuer's SPKI, and [precertTbs]. */
    fun embedded(
        sct: SignedSct,
        issuerSpkiHash: ByteString,
        precertTbs: ByteArray,
    ): ByteArray {
        require(issuerSpkiHash.size == SHA256_BYTES) { "an issuer key hash of ${issuerSpkiHash.size} bytes" }
        return signed(sct, PRECERT_ENTRY) {
            write(issuerSpkiHash)
            u24Prefixed(precertTbs)
        }
    }

    private inline fun signed(
        sct: SignedSct,
        entryType: Int,
        entry: Buffer.() -> Unit,
    ): ByteArray =
        Buffer()
            .apply {
                writeByte(0)
                writeByte(0)
                writeLong(sct.timestamp)
                writeShort(entryType)
                entry()
                writeShort(sct.extensions.size)
                write(sct.extensions)
            }.readByteArray()

    /** A parsed certificate is at most `MAX_CERT_BYTES` and its TBS a little more (§9.2), far below 2^24. */
    private fun Buffer.u24Prefixed(bytes: ByteArray) {
        writeByte(bytes.size shr 16)
        writeShort(bytes.size)
        write(bytes)
    }
}
