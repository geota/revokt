// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.verify.crx

import okio.Buffer
import okio.ByteString.Companion.toByteString
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** Test keys standing in for the CRLSet key, Google's publisher key and the third production key (crlset.md). */
internal object TestCrxKeys {
    val crlSet: KeyPair by lazy { rsa() }
    val publisher: KeyPair by lazy { ec() }
    val third: KeyPair by lazy { rsa() }

    /** The pin of [key]: the SHA-256 of its SPKI as carried. */
    fun sha256(key: KeyPair): ByteArray = spki(key).toByteString().sha256().toByteArray()

    fun spki(key: KeyPair): ByteArray = key.public.encoded

    fun rsa(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    fun ec(curve: String = "secp256r1"): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()
}

/**
 * A test CRX3 writer (crlset.md "CRX3 verification"): the frame, a `CrxFileHeader` written field by field and the
 * archive, every proof signed over the signed message by the JDK. Each field can be overridden or made to lie, so each
 * clause of [Crx3] has a file that breaks it alone. Defaults mirror a production CRLSet CRX: three proofs, the CRLSet
 * key's and a third key's under `sha256_with_rsa` and the publisher key's under `sha256_with_ecdsa`, and a `crx_id`
 * naming the CRLSet key.
 */
internal class TestCrx(
    var archive: ByteArray = "an archive".encodeToByteArray(),
) {
    /** One `AsymmetricKeyProof`: field 2 (RSA) or 3 (ECDSA), the key carried and the key that signs. */
    class Proof(
        var field: Int,
        var key: KeyPair,
    ) {
        /** The `public_key` bytes instead of [key]'s SPKI. */
        var publicKey: ByteArray? = null

        /** The signature algorithm instead of the field's. */
        var algorithm: String? = null

        /** The signature instead of the computed one. */
        var signature: ByteArray? = null

        /** Flip the low bit of the signature's last byte. */
        var flip: Boolean = false
    }

    var magic: ByteArray = "Cr24".encodeToByteArray()
    var version: Long = 3

    /** The header length written instead of the header's own. */
    var headerLength: Long? = null

    val proofs: MutableList<Proof> =
        mutableListOf(
            Proof(RSA, TestCrxKeys.crlSet),
            Proof(RSA, TestCrxKeys.third),
            Proof(ECDSA, TestCrxKeys.publisher),
        )

    var crxId: ByteArray = TestCrxKeys.sha256(TestCrxKeys.crlSet).copyOfRange(0, 16)

    /** The `signed_header_data` bytes instead of a `SignedData` of [crxId]. */
    var signedHeaderData: ByteArray? = null

    /** The `signed_header_data` the proofs sign instead of the one written. */
    var signedOver: ByteArray? = null

    /** Raw header bytes written before the proofs and after them. */
    var headerBefore: ByteArray = ByteArray(0)
    var headerAfter: ByteArray = ByteArray(0)

    /** Write `signed_header_data` this many times (each signed message uses the last). */
    var signedHeaderDataCopies: Int = 1

    /** The header bytes instead of the encoded one. */
    var header: ByteArray? = null

    fun signedHeader(): ByteArray = signedHeaderData ?: Protobuf.bytesField(1, crxId)

    fun headerBytes(): ByteArray {
        header?.let { return it }
        val shd = signedHeader()
        val message = message(signedOver ?: shd)
        val out = Buffer().write(headerBefore)
        for (p in proofs) {
            val sig = (p.signature ?: sign(p, message)).copyOf()
            if (p.flip) sig[sig.size - 1] = (sig[sig.size - 1].toInt() xor 1).toByte()
            val proof = Protobuf.bytesField(1, p.publicKey ?: TestCrxKeys.spki(p.key)) + Protobuf.bytesField(2, sig)
            out.write(Protobuf.bytesField(p.field.toLong(), proof))
        }
        repeat(signedHeaderDataCopies) { i ->
            val last = i == signedHeaderDataCopies - 1
            out.write(Protobuf.bytesField(SIGNED_HEADER_DATA, if (last) shd else Protobuf.bytesField(1, ByteArray(16))))
        }
        out.write(headerAfter)
        return out.readByteArray()
    }

    fun bytes(): ByteArray {
        val h = headerBytes()
        return Buffer()
            .write(magic)
            .writeIntLe(version.toInt())
            .writeIntLe((headerLength ?: h.size.toLong()).toInt())
            .write(h)
            .write(archive)
            .readByteArray()
    }

    /** The signed message over [shd] and the archive. */
    fun message(shd: ByteArray): ByteArray =
        Buffer()
            .write("CRX3 SignedData\u0000".encodeToByteArray())
            .writeIntLe(shd.size)
            .write(shd)
            .write(archive)
            .readByteArray()

    /** Signatures already made, so one writer gives the same bytes on every call (ECDSA's vary in length). */
    private val signatures = HashMap<Triple<Proof, String, okio.ByteString>, ByteArray>()

    private fun sign(
        p: Proof,
        message: ByteArray,
    ): ByteArray {
        val algorithm = p.algorithm ?: if (p.key.public.algorithm == "RSA") "SHA256withRSA" else "SHA256withECDSA"
        return signatures.getOrPut(Triple(p, algorithm, message.toByteString().sha256())) {
            Signature.getInstance(algorithm).run {
                initSign(p.key.private)
                update(message)
                sign()
            }
        }
    }

    companion object {
        const val RSA = 2
        const val ECDSA = 3
        const val SIGNED_HEADER_DATA = 10000L

        /** Pins for [TestCrxKeys]: the CRLSet key and the publisher key. */
        val crlSetPin: ByteArray get() = TestCrxKeys.sha256(TestCrxKeys.crlSet)
        val publisherPin: ByteArray get() = TestCrxKeys.sha256(TestCrxKeys.publisher)
    }
}

/** A protobuf wire writer for the tests, independent of [ProtobufReader]. */
internal object Protobuf {
    fun varint(value: Long): ByteArray {
        val out = Buffer()
        var v = value
        while (true) {
            if (v and 0x7FL.inv() == 0L) {
                out.writeByte(v.toInt())
                return out.readByteArray()
            }
            out.writeByte(((v and 0x7F) or 0x80).toInt())
            v = v ushr 7
        }
    }

    fun tag(
        number: Long,
        wireType: Int,
    ): ByteArray = varint((number shl 3) or wireType.toLong())

    fun bytesField(
        number: Long,
        bytes: ByteArray,
    ): ByteArray = tag(number, 2) + varint(bytes.size.toLong()) + bytes
}
