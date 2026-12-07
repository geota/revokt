// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.walker.Cert
import dev.revokt.engine.walker.WalkerCerts
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * onecrl.md §3 "A denylist hit" (`DenylistMatchTest`): `path[index]` hits when `SHA-256(rawSpki)` is in `spkiSha256`,
 * whichever certificate of the path it is, the anchor included; the hash is over the SPKI TLV. The path aggregation
 * is the L1/L2 layer's (#526). The keys are the walker's test keys: no real Chromium or webpki entry.
 */
class DenylistMatchTest {
    private val leafKey = WalkerCerts.rsaKey()
    private val intermediateKey = WalkerCerts.rsaKey()
    private val rootKey = WalkerCerts.ecKey()

    private fun cert(
        subject: String,
        issuer: String,
        spki: ByteArray,
    ): Cert =
        WalkerCerts.cert(
            TestCert(issuer = TestCert.name(issuer), subject = TestCert.name(subject), spki = spki).der,
        )

    private val path: List<Cert> =
        listOf(
            cert("leaf.example", "Intermediate", leafKey.spki),
            cert("Intermediate", "Root", intermediateKey.spki),
            cert("Root", "Root", rootKey.spki),
        )

    private fun sha256Hex(bytes: ByteArray): String = bytes.toByteString().sha256().hex()

    /** The tag and length bytes of a DER TLV. */
    private fun headerLength(tlv: ByteArray): Int = if (tlv[1] < 0) 2 + (tlv[1].toInt() and 0x7f) else 2

    private fun hits(vararg spkiSha256: String): List<List<String?>> {
        val file = DenylistFile.parse(TestDenylist.json(spkiSha256 = spkiSha256.sorted()).encodeToByteArray())
        return path.indices.map { file.hits(path, it) }
    }

    @Test
    fun `a listed SPKI is one hit with no record id on the leaf, an intermediate or the anchor`() {
        for ((i, key) in listOf(leafKey, intermediateKey, rootKey).withIndex()) {
            val expected = List(3) { if (it == i) listOf<String?>(null) else emptyList() }
            assertEquals(expected, hits(sha256Hex(key.spki)), "certificate $i")
        }
    }

    @Test
    fun `every listed certificate of the path hits, each once`() {
        val all = hits(sha256Hex(leafKey.spki), sha256Hex(intermediateKey.spki), sha256Hex(rootKey.spki))
        assertEquals(List(3) { listOf<String?>(null) }, all)
    }

    @Test
    fun `the hash is over the SPKI TLV, not its contents, the certificate or another SPKI`() {
        val leafSpki = leafKey.spki
        val near =
            listOf(
                // The SPKI's contents without its tag and length: webpki's form, which the job wraps before hashing.
                sha256Hex(leafSpki.copyOfRange(headerLength(leafSpki), leafSpki.size)),
                sha256Hex(path[0].der),
                // One byte of the SPKI changed.
                sha256Hex(leafSpki.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }),
            )
        assertEquals(List(3) { emptyList<String?>() }, hits(*near.toTypedArray()))
    }

    @Test
    fun `an empty denylist hits nothing, and contains reads the same set`() {
        assertEquals(List(3) { emptyList<String?>() }, hits())
        val file =
            DenylistFile.parse(
                TestDenylist.json(spkiSha256 = listOf(sha256Hex(rootKey.spki))).encodeToByteArray(),
            )
        assertTrue(path[2].spkiHash in file)
        assertFalse(path[0].spkiHash in file)
    }
}
