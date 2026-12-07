// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.verify.crx

import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.crlset.ProductionCrlSet
import dev.revokt.engine.verify.crx.TestCrx.Companion.ECDSA
import dev.revokt.engine.verify.crx.TestCrx.Companion.RSA
import dev.revokt.verify.JcaSignatureVerifier
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** crlset.md "CRX3 verification", one case per clause (test-plan "M2 CRLSet rows", `Crx3VerifierTest`). */
class Crx3VerifierTest {
    private val jca = JcaSignatureVerifier()

    private fun verify(
        crx: ByteArray,
        verifier: SignatureVerifier = jca,
        publisherPin: ByteArray = TestCrx.publisherPin,
    ): Crx3Result = Crx3.verify(crx, TestCrx.crlSetPin, publisherPin, verifier)

    private fun verifies(crx: TestCrx) {
        val bytes = crx.bytes()
        val result = verify(bytes)
        val verified = assertIs<Crx3Result.Verified>(result, "$result")
        assertEquals(bytes.size - crx.archive.size, verified.archiveOffset)
    }

    private fun invalid(
        clause: Crx3Clause,
        crx: ByteArray,
        verifier: SignatureVerifier = jca,
        publisherPin: ByteArray = TestCrx.publisherPin,
    ): Crx3Result.Invalid {
        val result = verify(crx, verifier, publisherPin)
        val invalid = assertIs<Crx3Result.Invalid>(result, "$result")
        assertEquals(clause, invalid.clause, "$invalid")
        return invalid
    }

    private fun invalid(
        clause: Crx3Clause,
        configure: TestCrx.() -> Unit,
    ): Crx3Result.Invalid = invalid(clause, TestCrx().apply(configure).bytes())

    @Test
    fun `a CRX of the production shape verifies, its archive after the header`() {
        verifies(TestCrx())
        verifies(TestCrx(archive = ByteArray(0)))
    }

    @Test
    fun `the production file verifies under the default pins`() {
        val crx = ProductionCrlSet.crx
        val result = Crx3.verify(crx, Crx3.CRLSET_KEY_SHA256, Crx3.PUBLISHER_KEY_SHA256, jca)
        assertEquals(ProductionCrlSet.ARCHIVE_OFFSET, assertIs<Crx3Result.Verified>(result, "$result").archiveOffset)
        // One flipped bit in the archive fails every proof; the test pins name another component.
        val flipped = crx.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val broken = Crx3.verify(flipped, Crx3.CRLSET_KEY_SHA256, Crx3.PUBLISHER_KEY_SHA256, jca)
        assertEquals(Crx3Clause.PROOF, assertIs<Crx3Result.Invalid>(broken).clause)
        invalid(Crx3Clause.HEADER, crx)
    }

    @Test
    fun `the pins are Chromium's and the CRLSet key's id is the component id`() {
        val alphabet = "abcdefghijklmnop"
        val id =
            Crx3.CRLSET_KEY_SHA256.copyOfRange(0, 16).joinToString("") {
                val b = it.toInt() and 0xFF
                "${alphabet[b shr 4]}${alphabet[b and 0xF]}"
            }
        assertEquals("hfnkpimlhhgieaddgfemjhofmfblmnib", id)
        // Chromium's kPublisherTestKeyHash and kPublisherKeyHash (crx_verifier.cc at #508's pin), byte for byte.
        val chromiumTestKey =
            "6c 46 41 3b 00 d0 fa 0e 72 c8 d2 5f 64 f3 a6 17 03 0d de 21 61 be b7 95 91 95 83 68 12 e9 78 1e"
        val chromiumPublisherKey =
            "61 f7 f2 a6 bf cf 74 cd 0b c1 fe 24 97 cc 9b 04 25 4c 65 8f 79 f2 14 53 92 86 7e a8 36 63 67 cf"
        assertEquals(chromiumTestKey.replace(" ", ""), Crx3.TEST_PUBLISHER_KEY_SHA256.toByteString().hex())
        assertEquals(chromiumPublisherKey.replace(" ", ""), Crx3.PUBLISHER_KEY_SHA256.toByteString().hex())
    }

    @Test
    fun `the frame is Cr24, version 3 and a header of at most 64 KiB within the file`() {
        invalid(Crx3Clause.FRAME) { magic = "CrOD".encodeToByteArray() }
        invalid(Crx3Clause.FRAME) { magic = "Cr23".encodeToByteArray() }
        invalid(Crx3Clause.FRAME) { version = 2 }
        invalid(Crx3Clause.FRAME) { version = 4 }
        invalid(Crx3Clause.FRAME) { version = 0x0300_0000 }
        val crx = TestCrx().bytes()
        for (n in 0 until 12) invalid(Crx3Clause.FRAME, crx.copyOf(n))
        // The header runs one byte past the file: every byte of the file is header, and one more is missing. One
        // writer gives both lengths, since another's ECDSA signatures may differ in length.
        val short = TestCrx(archive = ByteArray(0))
        val header = short.headerBytes().size
        invalid(Crx3Clause.FRAME, short.apply { headerLength = header + 1L }.bytes())
        invalid(Crx3Clause.FRAME) { headerLength = 0xFFFF_FFFFL }
        // 64 KiB of header verifies (an unknown field pads it); 64 KiB + 1 is over the bound.
        val padded = TestCrx()
        val pad = { n: Int -> padded.apply { headerAfter = Protobuf.bytesField(99, ByteArray(n)) } }
        val base = pad(0).headerBytes().size
        // The length varint grows by two bytes; shrink until the header is exactly 64 KiB.
        var n = Crx3.MAX_HEADER_BYTES - base
        while (pad(n).headerBytes().size > Crx3.MAX_HEADER_BYTES) n--
        assertEquals(Crx3.MAX_HEADER_BYTES, pad(n).headerBytes().size)
        verifies(pad(n))
        assertEquals(Crx3.MAX_HEADER_BYTES + 1, pad(n + 1).headerBytes().size)
        invalid(Crx3Clause.FRAME, pad(n + 1).bytes())
    }

    @Test
    fun `a zip token anywhere in the header is refused`() {
        for (token in listOf(
            byteArrayOf(0x50, 0x4B, 5, 6),
            byteArrayOf(0x50, 0x4B, 6, 7),
            byteArrayOf(0x50, 0x4B, 6, 6),
        )) {
            invalid(Crx3Clause.ZIP_TOKEN) { headerAfter = Protobuf.bytesField(99, token) }
            invalid(Crx3Clause.ZIP_TOKEN) { headerBefore = Protobuf.bytesField(4, byteArrayOf(1) + token) }
        }
        // Near misses and the tokens in the archive are not the header's.
        verifies(
            TestCrx().apply {
                headerAfter =
                    Protobuf.bytesField(99, byteArrayOf(0x50, 0x4B, 5, 7, 0x50, 0x4B, 3, 4))
            },
        )
        verifies(TestCrx(archive = byteArrayOf(0x50, 0x4B, 5, 6, 0x50, 0x4B, 6, 7, 0x50, 0x4B, 6, 6)))
    }

    @Test
    fun `a header that is no CrxFileHeader, a signed_header_data that is no SignedData or another crx_id is refused`() {
        invalid(Crx3Clause.HEADER) { header = byteArrayOf(0x12, 0x05, 0x00) } // field 2, 5 bytes, 1 given
        invalid(Crx3Clause.HEADER) { header = byteArrayOf(0x07) } // wire type 7
        // A tag or a length over 5 bytes, which protobuf refuses though the bytes are unsigned.
        invalid(Crx3Clause.HEADER) {
            headerBefore =
                byteArrayOf(0xA2.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0, 0)
        }
        invalid(Crx3Clause.HEADER) {
            headerBefore =
                byteArrayOf(0x22, 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0)
        }
        invalid(Crx3Clause.HEADER) { headerAfter = byteArrayOf(0x12, 0x02, 0x0A, 0x05) } // a proof cut inside
        invalid(Crx3Clause.HEADER) { signedHeaderData = byteArrayOf(0x0A, 0x10) } // crx_id of 16 bytes, none given
        invalid(Crx3Clause.HEADER) { signedHeaderData = byteArrayOf(0x0C) } // an end-group tag outside a group
        invalid(Crx3Clause.HEADER) { crxId = TestCrx.publisherPin.copyOfRange(0, 16) }
        invalid(Crx3Clause.HEADER) { crxId = TestCrx.crlSetPin.copyOfRange(0, 15) }
        invalid(Crx3Clause.HEADER) { crxId = TestCrx.crlSetPin }
        invalid(Crx3Clause.HEADER) { signedHeaderData = ByteArray(0) } // no crx_id: empty, as protobuf reads it
        invalid(Crx3Clause.HEADER) { signedHeaderDataCopies = 0 } // no signed_header_data at all
    }

    @Test
    fun `at most eight proofs`() {
        val extra = { n: Int -> TestCrx().apply { repeat(n) { proofs += TestCrx.Proof(RSA, TestCrxKeys.third) } } }
        verifies(extra(5))
        assertEquals(Crx3.MAX_PROOFS, extra(5).proofs.size)
        invalid(Crx3Clause.HEADER, extra(6).bytes())
        val nine = TestCrx().apply { repeat(6) { proofs += TestCrx.Proof(ECDSA, TestCrxKeys.publisher) } }
        invalid(Crx3Clause.HEADER, nine.bytes())
    }

    @Test
    fun `a proof under the CRLSet key and one under the publisher key are required`() {
        invalid(Crx3Clause.REQUIRED_KEY) { proofs.removeAt(0) }
        invalid(Crx3Clause.REQUIRED_KEY) { proofs.removeAt(2) }
        invalid(Crx3Clause.REQUIRED_KEY) { proofs.clear() }
        // The publisher pin is the publisher key's hash, not another proof's.
        invalid(Crx3Clause.REQUIRED_KEY) { proofs[2] = TestCrx.Proof(ECDSA, TestCrxKeys.ec()) }
        // Either key may come in any order, and the CRLSet key's proof need not be first.
        verifies(TestCrx().apply { proofs.reverse() })
    }

    @Test
    fun `Chromium's test publisher key is never the publisher key`() {
        val crx = TestCrx().bytes()
        // Refused for the pin itself, before any proof is read, so not even a proof under the test key could pass.
        val pinned = invalid(Crx3Clause.REQUIRED_KEY, crx, publisherPin = Crx3.TEST_PUBLISHER_KEY_SHA256)
        assertTrue("test publisher key" in pinned.detail, pinned.detail)
        val sloppy = invalid(Crx3Clause.REQUIRED_KEY, byteArrayOf(1), publisherPin = Crx3.TEST_PUBLISHER_KEY_SHA256)
        assertTrue("test publisher key" in sloppy.detail, sloppy.detail)
        // In place of the publisher's proof, a proof under another key: no publisher proof under the production pins.
        val result = Crx3.verify(crx, TestCrx.crlSetPin, Crx3.PUBLISHER_KEY_SHA256, jca)
        assertEquals(Crx3Clause.REQUIRED_KEY, assertIs<Crx3Result.Invalid>(result).clause)
    }

    @Test
    fun `a proof's key must be of its field's kind and parse`() {
        // Checked by the verifier itself, before any signature: even a verifier that verifies everything is not asked.
        val permissive =
            object : SignatureVerifier by jca {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = VerifyResult.VERIFIED
            }
        for (configure in listOf<TestCrx.() -> Unit>({ proofs[2].field = RSA }, { proofs[0].field = ECDSA })) {
            val wrongKind = invalid(Crx3Clause.PROOF, TestCrx().apply(configure).bytes(), permissive)
            assertTrue("proof under a key of" in wrongKind.detail, wrongKind.detail)
        }
        assertIs<Crx3Result.Verified>(verify(TestCrx().bytes(), permissive))
        invalid(Crx3Clause.PROOF) { proofs[2].field = RSA } // the EC publisher key under sha256_with_rsa
        invalid(Crx3Clause.PROOF) { proofs[0].field = ECDSA } // the RSA CRLSet key under sha256_with_ecdsa
        invalid(Crx3Clause.PROOF) { proofs[1].publicKey = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01) }
        invalid(Crx3Clause.PROOF) { proofs[1].publicKey = ByteArray(0) }
        invalid(Crx3Clause.PROOF) { proofs[1].publicKey = TestCrxKeys.spki(TestCrxKeys.third) + byteArrayOf(0) }
        // An Ed25519 key is neither RSA nor EC.
        val ed =
            java.security.KeyPairGenerator
                .getInstance("Ed25519")
                .generateKeyPair()
        invalid(Crx3Clause.PROOF) { proofs += TestCrx.Proof(ECDSA, ed).apply { signature = ByteArray(64) } }
    }

    @Test
    fun `every proof verifies over the signed header data and the archive`() {
        for (i in 0 until 3) invalid(Crx3Clause.PROOF) { proofs[i].flip = true }
        invalid(Crx3Clause.PROOF) { proofs[1].signature = ByteArray(0) }
        invalid(Crx3Clause.PROOF) { proofs[2].algorithm = "SHA384withECDSA" }
        invalid(Crx3Clause.PROOF) { proofs[0].algorithm = "SHA1withRSA" }
        // One flipped bit in signed_header_data (in an unknown field, so the crx_id still names the key) breaks them all.
        invalid(Crx3Clause.PROOF) {
            signedHeaderData = Protobuf.bytesField(1, crxId) + Protobuf.bytesField(2, byteArrayOf(1))
            signedOver = Protobuf.bytesField(1, crxId) + Protobuf.bytesField(2, byteArrayOf(0))
        }
        val crx = TestCrx().bytes()
        for (at in listOf(crx.size - 1, crx.size - TestCrx().archive.size)) {
            invalid(Crx3Clause.PROOF, crx.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() })
        }
        // The signed length is little-endian: a message signed with a big-endian length fails.
        val bigEndian =
            object : SignatureVerifier by jca {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult {
                    assertContentEquals("CRX3 SignedData\u0000".encodeToByteArray(), message.copyOfRange(0, 16))
                    val n = TestCrx().signedHeader().size
                    assertContentEquals(byteArrayOf(n.toByte(), 0, 0, 0), message.copyOfRange(16, 20))
                    return jca.verify(sigAlg, spki, message, signature)
                }
            }
        assertIs<Crx3Result.Verified>(verify(crx, bigEndian))
    }

    @Test
    fun `a fourth proof under an unknown key that verifies is accepted`() {
        verifies(TestCrx().apply { proofs += TestCrx.Proof(ECDSA, TestCrxKeys.ec()) })
        verifies(TestCrx().apply { proofs += TestCrx.Proof(ECDSA, TestCrxKeys.ec("secp384r1")) })
        // ... but not one that fails.
        invalid(Crx3Clause.PROOF) { proofs += TestCrx.Proof(RSA, TestCrxKeys.rsa()).apply { flip = true } }
    }

    @Test
    fun `unknown fields are skipped and the last signed_header_data counts`() {
        verifies(
            TestCrx().apply {
                headerBefore =
                    Protobuf.bytesField(4, "verified contents".encodeToByteArray()) + Protobuf.tag(5, 0) +
                    Protobuf.varint(-1)
                headerAfter =
                    Protobuf.tag(6, 1) + ByteArray(8) + Protobuf.tag(7, 5) + ByteArray(4) +
                    // A group, nested, then a known field number with another wire type: unknown.
                    Protobuf.tag(8, 3) + Protobuf.tag(9, 3) + Protobuf.tag(9, 4) + Protobuf.tag(8, 4) +
                    Protobuf.tag(2, 0) + Protobuf.varint(5) + Protobuf.tag(10000, 0) + Protobuf.varint(1)
            },
        )
        verifies(TestCrx().apply { signedHeaderDataCopies = 2 })
        verifies(
            TestCrx().apply {
                signedHeaderData =
                    Protobuf.bytesField(1, ByteArray(16)) + Protobuf.bytesField(1, crxId)
            },
        )
        verifies(
            TestCrx().apply {
                signedHeaderData =
                    Protobuf.tag(1, 0) + Protobuf.varint(7) + Protobuf.bytesField(1, crxId)
            },
        )
        // A proof's own unknown and repeated fields: the last public_key and signature count.
        val proofKey = TestCrxKeys.spki(TestCrxKeys.third)
        val crx = TestCrx()
        val shd = crx.signedHeader()
        val sig =
            java.security.Signature.getInstance("SHA256withRSA").run {
                initSign(TestCrxKeys.third.private)
                update(crx.message(shd))
                sign()
            }
        crx.proofs.removeAt(1)
        crx.headerAfter =
            Protobuf.bytesField(
                2,
                Protobuf.bytesField(1, ByteArray(3)) + Protobuf.bytesField(1, proofKey) + Protobuf.tag(3, 0) +
                    Protobuf.varint(1) + Protobuf.bytesField(2, ByteArray(9)) + Protobuf.bytesField(2, sig),
            )
        verifies(crx)
    }

    @Test
    fun `any answer but VERIFIED is refused, a throw recorded`() {
        val crx = TestCrx().bytes()
        val unsupported =
            object : SignatureVerifier by jca {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = VerifyResult.UNSUPPORTED
            }
        invalid(Crx3Clause.PROOF, crx, unsupported)
        var calls = 0
        val lastFails =
            object : SignatureVerifier by jca {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = if (++calls == 3) VerifyResult.INVALID else VerifyResult.VERIFIED
            }
        invalid(Crx3Clause.PROOF, crx, lastFails)
        val throws =
            object : SignatureVerifier by jca {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = error("provider broke")
            }
        assertEquals("provider broke", invalid(Crx3Clause.PROOF, crx, throws).verifierError)
    }

    @Test
    fun `each proof is verified under its field's algorithm`() {
        val seen = ArrayList<String>()
        val recording =
            object : SignatureVerifier by jca {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult {
                    seen +=
                        dev.revokt.engine.parse.VerifierInput
                            .algorithm(sigAlg)
                            .let { "${it?.oid} ${it?.noParameters}" }
                    return VerifyResult.VERIFIED
                }
            }
        assertIs<Crx3Result.Verified>(verify(TestCrx().bytes(), recording))
        assertEquals(
            listOf("1.2.840.113549.1.1.11 true", "1.2.840.113549.1.1.11 true", "1.2.840.10045.4.3.2 true"),
            seen,
        )
    }

    @Test
    fun `a pin is a SHA-256`() {
        assertFailsWith<IllegalArgumentException> {
            Crx3.verify(
                TestCrx().bytes(),
                ByteArray(31),
                TestCrx.publisherPin,
                jca,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            Crx3.verify(
                TestCrx().bytes(),
                TestCrx.crlSetPin,
                ByteArray(33),
                jca,
            )
        }
        assertTrue(Crx3Result.Verified(12).toString().contains("12"))
        assertTrue(Crx3Result.Invalid(Crx3Clause.PROOF, "d", "e").toString().contains("e"))
    }
}
