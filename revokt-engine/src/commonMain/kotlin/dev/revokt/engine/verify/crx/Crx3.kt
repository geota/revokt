// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.verify.crx

import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.parse.VerifierInput
import dev.revokt.verify.verifyClassified
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString

/** The clause of crlset.md "CRX3 verification" a CRX broke, one per bullet; each is `CRX_INVALID`. */
internal enum class Crx3Clause {
    /** Not `Cr24`, version 3 and a header length of at most 64 KiB within the file. */
    FRAME,

    /** The header holds `PK\x05\x06`, `PK\x06\x07` or `PK\x06\x06`. */
    ZIP_TOKEN,

    /**
     * The header is not a `CrxFileHeader`, its `signed_header_data` not a `SignedData` or its `crx_id` not the CRLSet
     * key's id, or it holds over [Crx3.MAX_PROOFS] proofs.
     */
    HEADER,

    /** A proof's key is not of its field's kind or does not parse, or its signature is anything but `VERIFIED`. */
    PROOF,

    /** No proof under the CRLSet key, or none under the publisher key. */
    REQUIRED_KEY,
}

/** What [Crx3.verify] found: [Verified] with where the archive starts, or [Invalid] (`CRX_INVALID`). */
internal sealed class Crx3Result {
    /** Every clause holds; the archive is the CRX's bytes from [archiveOffset] on. */
    class Verified(
        val archiveOffset: Int,
    ) : Crx3Result() {
        override fun toString(): String = "Verified(archive at $archiveOffset)"
    }

    /** [clause] broken, with a [detail] for the log and the verifier's message when it threw ([verifierError]). */
    class Invalid(
        val clause: Crx3Clause,
        val detail: String,
        val verifierError: String? = null,
    ) : Crx3Result() {
        override fun toString(): String = "Invalid($clause: $detail${verifierError?.let { ", $it" } ?: ""})"
    }
}

/**
 * crlset.md "CRX3 verification": Chromium's `crx_file::Verify` with `CRX3_WITH_PUBLISHER_PROOF` and the CRLSet key as the
 * required key (`crx_verifier.cc`), with three stricter bounds: a header of at most [MAX_HEADER_BYTES], at most
 * [MAX_PROOFS] proofs, and a `crx_id` that must name the CRLSet key. Every signature goes through spec §3's
 * [SignatureVerifier] ([verifyClassified]); nothing here verifies one itself.
 *
 * The file is `Cr24`, version 3 and header length N (both little-endian `uint32`), N header bytes, then the archive. The
 * header is crx3.proto's `CrxFileHeader`: `sha256_with_rsa` (2) and `sha256_with_ecdsa` (3), repeated
 * `AsymmetricKeyProof { public_key (1), signature (2) }`, and `signed_header_data` (10000), the bytes of a
 * `SignedData { crx_id (1) }`. A field of a known number but another wire type is an unknown field, as protobuf reads
 * it; a non-repeated field given twice keeps its last value. Every proof signs `"CRX3 SignedData\x00"`, the
 * little-endian length of `signed_header_data`, its bytes and the archive.
 *
 * The caller caps the file's size (`MAX_CRX_BYTES`, on the fetch and the load); the signed message is built once and
 * shared by every proof, so memory is about twice the file.
 */
internal object Crx3 {
    /** The header length bound (crlset.md; Chromium takes any `int`). */
    const val MAX_HEADER_BYTES: Int = 64 * 1024

    /** The proof bound (crlset.md; Chromium takes any number). Production CRLSet files carry three. */
    const val MAX_PROOFS: Int = 8

    /** Chromium's `kCrlSetPublicKeySHA256` (`crl_set_component_installer.cc`), the CRLSet component's RSA-2048 key. */
    val CRLSET_KEY_SHA256: ByteArray = hex("75daf8cb77684033654c97e5c51bcd817b1eeb112ce1a4338cf5725eedb84397")

    /** Chromium's `kPublisherKeyHash` (`crx_verifier.cc`), Google's P-256 CRX3 publisher key "ecdsa_2017_public". */
    val PUBLISHER_KEY_SHA256: ByteArray = hex("61f7f2a6bfcf74cd0bc1fe2497cc9b04254c658f79f2145392867ea8366367cf")

    /**
     * Chromium's `kPublisherTestKeyHash` (`crx_verifier.cc`), the publisher key's test counterpart, which Chromium accepts
     * only under `CRX3_WITH_TEST_PUBLISHER_PROOF`. Never accepted here: a publisher pin equal to it fails every CRX.
     */
    val TEST_PUBLISHER_KEY_SHA256: ByteArray =
        hex("6c46413b00d0fa0e72c8d25f64f3a617030dde2161beb7959195836812e9781e")

    private val MAGIC = byteArrayOf('C'.code.toByte(), 'r'.code.toByte(), '2'.code.toByte(), '4'.code.toByte())
    private const val VERSION = 3L
    private const val PREFIX_BYTES = 12

    /** `PK\x05\x06` (end of central directory), `PK\x06\x07` (zip64 locator), `PK\x06\x06` (zip64 end record). */
    private val ZIP_TOKENS: List<ByteArray> =
        listOf(byteArrayOf(0x50, 0x4B, 5, 6), byteArrayOf(0x50, 0x4B, 6, 7), byteArrayOf(0x50, 0x4B, 6, 6))

    private val CONTEXT = "CRX3 SignedData\u0000".encodeToByteArray()

    private const val RSA_PROOFS = 2L
    private const val ECDSA_PROOFS = 3L
    private const val SIGNED_HEADER_DATA = 10000L
    private const val PUBLIC_KEY = 1L
    private const val SIGNATURE = 2L
    private const val CRX_ID = 1L
    private const val CRX_ID_BYTES = 16

    private const val RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
    private const val EC_PUBLIC_KEY = "1.2.840.10045.2.1"

    /** `AlgorithmIdentifier { sha256WithRSAEncryption }` (1.2.840.113549.1.1.11), NULL parameters (RFC 4055 §5). */
    private val SHA256_WITH_RSA =
        byteArrayOf(
            0x30,
            0x0D,
            0x06,
            0x09,
            0x2A,
            0x86.toByte(),
            0x48,
            0x86.toByte(),
            0xF7.toByte(),
            0x0D,
            0x01,
            0x01,
            0x0B,
            0x05,
            0x00,
        )

    /** `AlgorithmIdentifier { ecdsa-with-SHA256 }` (1.2.840.10045.4.3.2), parameters absent (RFC 5758 §3.2). */
    private val ECDSA_WITH_SHA256 =
        byteArrayOf(0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02)

    /** One `AsymmetricKeyProof`: its key and signature, and whether it came from `sha256_with_rsa`. */
    private class Proof(
        val rsa: Boolean,
        val publicKey: ByteArray,
        val signature: ByteArray,
    )

    /** The header's proofs, in field order (`sha256_with_rsa` and `sha256_with_ecdsa` interleaved as given). */
    private class Header(
        val proofs: List<Proof>,
        val signedHeaderData: ByteArray,
    )

    /** A broken clause, thrown inside [verify] and returned from it as [Crx3Result.Invalid]. */
    private class Refusal(
        val invalid: Crx3Result.Invalid,
    ) : Exception(invalid.detail)

    private fun refuse(
        clause: Crx3Clause,
        detail: String,
        verifierError: String? = null,
    ): Nothing = throw Refusal(Crx3Result.Invalid(clause, detail, verifierError))

    /**
     * Verifies [crx] under the pins [crlSetKeySha256] (the required key, whose first 16 bytes are the `crx_id`) and
     * [publisherKeySha256], each the SHA-256 of a key's SPKI as carried, through [verifier]. The clauses are checked in
     * the spec's order, and every signature last, once the header has every required key. Never throws but a fatal
     * error ([verifyClassified]).
     */
    fun verify(
        crx: ByteArray,
        crlSetKeySha256: ByteArray,
        publisherKeySha256: ByteArray,
        verifier: SignatureVerifier,
    ): Crx3Result {
        require(crlSetKeySha256.size == SHA256_BYTES && publisherKeySha256.size == SHA256_BYTES) {
            "a pin is a SHA-256"
        }
        return try {
            if (publisherKeySha256.contentEquals(TEST_PUBLISHER_KEY_SHA256)) {
                refuse(Crx3Clause.REQUIRED_KEY, "the publisher pin is Chromium's test publisher key")
            }
            val archiveOffset = frame(crx)
            val header = header(crx, archiveOffset, crlSetKeySha256)
            val hashes = keys(header.proofs, crlSetKeySha256, publisherKeySha256)
            val message = signedMessage(crx, header.signedHeaderData, archiveOffset)
            for ((i, proof) in header.proofs.withIndex()) {
                val algorithm = if (proof.rsa) SHA256_WITH_RSA else ECDSA_WITH_SHA256
                val checked = verifier.verifyClassified(algorithm, proof.publicKey, message, proof.signature)
                if (checked.result != VerifyResult.VERIFIED) {
                    val key = hashes[i].toByteString().hex()
                    refuse(Crx3Clause.PROOF, "the proof under key $key is ${checked.result}", checked.error)
                }
            }
            Crx3Result.Verified(archiveOffset)
        } catch (r: Refusal) {
            r.invalid
        }
    }

    /** The first bullet: `Cr24`, version 3, a header of at most [MAX_HEADER_BYTES] within the file. The archive's offset. */
    private fun frame(crx: ByteArray): Int {
        if (crx.size < PREFIX_BYTES) refuse(Crx3Clause.FRAME, "${crx.size} bytes is shorter than a CRX3 prefix")
        if (!crx.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) refuse(Crx3Clause.FRAME, "not Cr24")
        val version = u32(crx, 4)
        if (version != VERSION) refuse(Crx3Clause.FRAME, "version $version, not 3")
        val headerLength = u32(crx, 8)
        if (headerLength > MAX_HEADER_BYTES) refuse(Crx3Clause.FRAME, "a $headerLength-byte header")
        val archiveOffset = PREFIX_BYTES + headerLength.toInt()
        if (crx.size < archiveOffset) refuse(Crx3Clause.FRAME, "a $headerLength-byte header past the file")
        return archiveOffset
    }

    /**
     * The second and third bullets over the header, `crx[PREFIX_BYTES, archiveOffset)`: no zip token, a `CrxFileHeader`
     * of at most [MAX_PROOFS] proofs whose last `signed_header_data` is a `SignedData` naming the CRLSet key.
     */
    private fun header(
        crx: ByteArray,
        archiveOffset: Int,
        crlSetKeySha256: ByteArray,
    ): Header {
        ZIP_TOKENS.firstOrNull { indexOf(crx, it, PREFIX_BYTES, archiveOffset) >= 0 }?.let {
            refuse(Crx3Clause.ZIP_TOKEN, "the header holds the zip token ${it.toByteString().hex()}")
        }
        val header =
            try {
                parseHeader(crx, PREFIX_BYTES, archiveOffset)
            } catch (e: ProtobufException) {
                refuse(Crx3Clause.HEADER, e.message.orEmpty())
            }
        val crxId =
            try {
                crxId(header.signedHeaderData)
            } catch (e: ProtobufException) {
                refuse(Crx3Clause.HEADER, "signed_header_data is no SignedData: ${e.message}")
            }
        if (!crxId.contentEquals(crlSetKeySha256.copyOfRange(0, CRX_ID_BYTES))) {
            refuse(Crx3Clause.HEADER, "the crx_id ${crxId.toByteString().hex()} is not the CRLSet key's")
        }
        return header
    }

    /**
     * The key half of the fourth bullet and the fifth: each proof's key parses as its field's kind, and among them are
     * the two pinned keys. Each proof's key hash, in proof order.
     */
    private fun keys(
        proofs: List<Proof>,
        crlSetKeySha256: ByteArray,
        publisherKeySha256: ByteArray,
    ): List<ByteArray> {
        val hashes =
            proofs.map { proof ->
                val keyOid = VerifierInput.spkiAlgorithm(proof.publicKey)?.oid
                if (keyOid != (if (proof.rsa) RSA_ENCRYPTION else EC_PUBLIC_KEY)) {
                    val field = if (proof.rsa) "sha256_with_rsa" else "sha256_with_ecdsa"
                    refuse(Crx3Clause.PROOF, "a $field proof under a key of ${keyOid ?: "no parseable SPKI"}")
                }
                proof.publicKey
                    .toByteString()
                    .sha256()
                    .toByteArray()
            }
        if (hashes.none { it.contentEquals(crlSetKeySha256) }) refuse(Crx3Clause.REQUIRED_KEY, "no CRLSet key proof")
        if (hashes.none { it.contentEquals(publisherKeySha256) }) refuse(Crx3Clause.REQUIRED_KEY, "no publisher proof")
        return hashes
    }

    /** The `CrxFileHeader` in `crx[start, end)`: its proofs, at most [MAX_PROOFS], and its last `signed_header_data`. */
    private fun parseHeader(
        crx: ByteArray,
        start: Int,
        end: Int,
    ): Header {
        val proofs = ArrayList<Proof>()
        var signedHeaderData = ByteArray(0)
        ProtobufReader(crx, start, end).forEachLengthDelimited { field ->
            when (field.number) {
                RSA_PROOFS, ECDSA_PROOFS -> {
                    if (proofs.size == MAX_PROOFS) throw ProtobufException("over $MAX_PROOFS proofs")
                    proofs += proof(crx, field, field.number == RSA_PROOFS)
                }

                SIGNED_HEADER_DATA -> {
                    signedHeaderData = crx.copyOfRange(field.start, field.end)
                }
            }
        }
        return Header(proofs, signedHeaderData)
    }

    /** The `AsymmetricKeyProof` in [field]'s bytes; an absent `public_key` or `signature` is empty, as in protobuf. */
    private fun proof(
        crx: ByteArray,
        field: ProtobufField,
        rsa: Boolean,
    ): Proof {
        var publicKey = ByteArray(0)
        var signature = ByteArray(0)
        ProtobufReader(crx, field.start, field.end).forEachLengthDelimited { f ->
            when (f.number) {
                PUBLIC_KEY -> publicKey = crx.copyOfRange(f.start, f.end)
                SIGNATURE -> signature = crx.copyOfRange(f.start, f.end)
            }
        }
        return Proof(rsa, publicKey, signature)
    }

    /** The `crx_id` of the `SignedData` in [signedHeaderData], empty when absent. */
    private fun crxId(signedHeaderData: ByteArray): ByteArray {
        var crxId = ByteArray(0)
        ProtobufReader(signedHeaderData).forEachLengthDelimited { f ->
            if (f.number == CRX_ID) crxId = signedHeaderData.copyOfRange(f.start, f.end)
        }
        return crxId
    }

    /** `"CRX3 SignedData\x00"`, the little-endian length of [signedHeaderData], its bytes and the archive. */
    private fun signedMessage(
        crx: ByteArray,
        signedHeaderData: ByteArray,
        archiveOffset: Int,
    ): ByteArray {
        val archiveBytes = crx.size - archiveOffset
        val out = ByteArray(CONTEXT.size + 4 + signedHeaderData.size + archiveBytes)
        CONTEXT.copyInto(out)
        var o = CONTEXT.size
        val n = signedHeaderData.size
        for (shift in 0 until 32 step 8) out[o++] = (n ushr shift).toByte()
        signedHeaderData.copyInto(out, o)
        o += n
        crx.copyInto(out, o, archiveOffset, crx.size)
        return out
    }

    /** The first index of [token] within `bytes[start, end)`, or -1. */
    private fun indexOf(
        bytes: ByteArray,
        token: ByteArray,
        start: Int,
        end: Int,
    ): Int {
        var i = start
        while (i + token.size <= end) {
            var j = 0
            while (j < token.size && bytes[i + j] == token[j]) j++
            if (j == token.size) return i
            i++
        }
        return -1
    }

    private fun u32(
        bytes: ByteArray,
        at: Int,
    ): Long =
        (bytes[at].toLong() and 0xFF) or ((bytes[at + 1].toLong() and 0xFF) shl 8) or
            ((bytes[at + 2].toLong() and 0xFF) shl 16) or ((bytes[at + 3].toLong() and 0xFF) shl 24)

    private const val SHA256_BYTES = 32

    private fun hex(text: String): ByteArray = text.decodeHex().toByteArray()
}
