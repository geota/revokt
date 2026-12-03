// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.RevoktTestingApi
import java.security.cert.X509Certificate

/**
 * One revoked (issuer SPKI, serial) pair for [FakeRevokt.setRevoked] (spec testing.md): the SHA-256 of the issuer's
 * `SubjectPublicKeyInfo` TLV and the leaf's serial content bytes as encoded (rawSerial, spec §4), the two values revokt's
 * engine is queried with. A value: equality is by content, and the getters return copies.
 */
@RevoktTestingApi
public class RevokedSerial private constructor(
    private val issuerHash: ByteArray,
    private val rawSerial: ByteArray,
) {
    /** The SHA-256 of the issuer's SPKI TLV, 32 bytes. A fresh copy. */
    public val issuerSpkiSha256: ByteArray get() = issuerHash.copyOf()

    /** The leaf's serial INTEGER content as encoded, sign byte and leading zeros kept. A fresh copy. */
    public val serial: ByteArray get() = rawSerial.copyOf()

    /** The engine's lookup key: issuer hash and serial in hex. */
    internal val key: String get() = key(issuerHash, rawSerial)

    override fun equals(other: Any?): Boolean =
        other is RevokedSerial && issuerHash.contentEquals(other.issuerHash) && rawSerial.contentEquals(other.rawSerial)

    override fun hashCode(): Int = 31 * issuerHash.contentHashCode() + rawSerial.contentHashCode()

    override fun toString(): String = "RevokedSerial(issuerSpkiSha256=${issuerHash.hex()}, serial=${rawSerial.hex()})"

    @RevoktTestingApi
    public companion object {
        private const val SHA256_BYTES = 32

        /**
         * The pair of [issuerSpkiSha256] and [serial], both copied. Throws [IllegalArgumentException] unless the hash is
         * 32 bytes and the serial is non-empty.
         */
        @JvmStatic
        public fun of(
            issuerSpkiSha256: ByteArray,
            serial: ByteArray,
        ): RevokedSerial {
            require(issuerSpkiSha256.size == SHA256_BYTES) {
                "issuerSpkiSha256 is a SHA-256, 32 bytes, got ${issuerSpkiSha256.size}"
            }
            require(serial.isNotEmpty()) { "serial is the serial INTEGER's content bytes, never empty" }
            return RevokedSerial(issuerSpkiSha256.copyOf(), serial.copyOf())
        }

        /**
         * The pair for [leaf] under [issuer], read from each certificate's `getEncoded()` as revokt's parser reads them
         * (spec §9.2): the SHA-256 of the issuer's SPKI TLV and the leaf's serial content bytes. Throws
         * [IllegalArgumentException] when either does not read as an X.509 certificate.
         */
        @JvmStatic
        public fun of(
            leaf: X509Certificate,
            issuer: X509Certificate,
        ): RevokedSerial {
            val leafSlice = requireNotNull(CertSlice.of(leaf.encoded)) { "the leaf does not read as a certificate" }
            val issuerSlice =
                requireNotNull(CertSlice.of(issuer.encoded)) { "the issuer does not read as a certificate" }
            return of(sha256(issuerSlice.spki), leafSlice.serial)
        }

        /** The engine's lookup key for a queried pair. */
        internal fun key(
            issuerSpkiSha256: ByteArray,
            serial: ByteArray,
        ): String = issuerSpkiSha256.hex() + "/" + serial.hex()
    }
}
