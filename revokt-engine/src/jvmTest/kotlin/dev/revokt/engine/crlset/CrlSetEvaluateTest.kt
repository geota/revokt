// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.engine.crlset.TestCrlSet.Companion.b64
import dev.revokt.engine.crlset.TestCrlSet.Companion.list
import dev.revokt.engine.crlset.TestCrlSet.Companion.sha256
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.Cert
import dev.revokt.engine.walker.WalkerCerts
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * crlset.md "A CRLSet hit on one certificate", the pure part of `CrlSetEvaluateTest` (test-plan "M2 CRLSet rows"): the
 * hit function over one found path, one case per clause. The path aggregation, expiry and `NO_DATA` cases join with the
 * CRLSet layer (#532).
 */
class CrlSetEvaluateTest {
    private val leafKey = WalkerCerts.rsaKey()
    private val intermediateKey = WalkerCerts.rsaKey()
    private val rootKey = WalkerCerts.ecKey()

    private fun cert(
        subject: String,
        issuer: String,
        spki: ByteArray,
        serial: ByteArray,
    ): Cert =
        WalkerCerts.cert(
            TestCert(
                serial = TestDer.tlv(0x02, serial),
                issuer = TestCert.name(issuer),
                subject = TestCert.name(subject),
                spki = spki,
            ).der,
        )

    private fun path(
        leafSerial: ByteArray = byteArrayOf(0x11),
        intermediateSerial: ByteArray = byteArrayOf(0x22),
        rootSerial: ByteArray = byteArrayOf(0x33),
    ): List<Cert> =
        listOf(
            cert("leaf.example", "Intermediate", leafKey.spki, leafSerial),
            cert("Intermediate", "Root", intermediateKey.spki, intermediateSerial),
            cert("Root", "Root", rootKey.spki, rootSerial),
        )

    private fun hits(
        file: TestCrlSet,
        path: List<Cert>,
    ): List<List<String?>> {
        val parsed = CrlSetFile.parse(file.bytes())
        return path.indices.map { parsed.hits(path, it) }
    }

    @Test
    fun `a blocked SPKI is a hit on the leaf, an intermediate and the anchor`() {
        val p = path()
        for ((i, key) in listOf(leafKey, intermediateKey, rootKey).withIndex()) {
            val expected = List(3) { if (it == i) listOf<String?>("BlockedSPKIs") else emptyList() }
            assertEquals(expected, hits(TestCrlSet().set("BlockedSPKIs", list(sha256(key.spki))), p), "certificate $i")
            // BlockedInterceptionSPKIs block as BlockedSPKIs do, under the same record id.
            assertEquals(expected, hits(TestCrlSet().set("BlockedInterceptionSPKIs", list(sha256(key.spki))), p))
        }
        // The hash is over the SPKI TLV, not its key bits or the certificate.
        val other =
            TestCrlSet().set(
                "BlockedSPKIs",
                list(sha256(leafKey.spki.copyOfRange(2, leafKey.spki.size)), sha256(p[0].der)),
            )
        assertEquals(List(3) { emptyList<String?>() }, hits(other, p))
    }

    @Test
    fun `a known-interception SPKI is no hit`() {
        val p = path()
        val file =
            TestCrlSet().set(
                "KnownInterceptionSPKIs",
                list(
                    *listOf(leafKey, intermediateKey, rootKey)
                        .map {
                            sha256(it.spki)
                        }.toTypedArray(),
                ),
            )
        assertEquals(List(3) { emptyList<String?>() }, hits(file, p))
    }

    @Test
    fun `a limited subject is a hit unless its own key is listed`() {
        val p = path()
        val subject = sha256(TestCert.name("Intermediate"))
        val allowed = TestCrlSet().set("LimitedSubjects", "{\"${b64(subject)}\":${list(sha256(intermediateKey.spki))}}")
        assertEquals(List(3) { emptyList<String?>() }, hits(allowed, p))
        val other = TestCrlSet().set("LimitedSubjects", "{\"${b64(subject)}\":${list(sha256(leafKey.spki))}}")
        assertEquals(listOf(emptyList(), listOf<String?>("LimitedSubjects"), emptyList()), hits(other, p))
        val none = TestCrlSet().set("LimitedSubjects", "{\"${b64(subject)}\":[]}")
        assertEquals(listOf(emptyList(), listOf<String?>("LimitedSubjects"), emptyList()), hits(none, p))
        // The anchor too, whatever its TerminalKind.
        val root = TestCrlSet().set("LimitedSubjects", "{\"${b64(sha256(TestCert.name("Root")))}\":[]}")
        assertEquals(listOf(emptyList(), emptyList(), listOf<String?>("LimitedSubjects")), hits(root, p))
    }

    @Test
    fun `a serial is a hit under the next certificate's SPKI hash only`() {
        val p = path()
        val underIssuer = TestCrlSet().record(sha256(intermediateKey.spki), byteArrayOf(0x11))
        assertEquals(listOf(listOf<String?>("serials"), emptyList(), emptyList()), hits(underIssuer, p))
        val intermediate = TestCrlSet().record(sha256(rootKey.spki), byteArrayOf(0x22))
        assertEquals(listOf(emptyList(), listOf<String?>("serials"), emptyList()), hits(intermediate, p))
        val otherParent =
            TestCrlSet()
                .record(
                    sha256(rootKey.spki),
                    byteArrayOf(0x11),
                ).record(sha256(leafKey.spki), byteArrayOf(0x11))
        assertEquals(List(3) { emptyList<String?>() }, hits(otherParent, p))
        // The anchor's serial is never looked up, even under its own key.
        val anchor = TestCrlSet().record(sha256(rootKey.spki), byteArrayOf(0x33))
        assertEquals(List(3) { emptyList<String?>() }, hits(anchor, p))
    }

    @Test
    fun `an unavailable issuer does not hide a SPKI hit or make the next readable certificate the issuer`() {
        val p = path()
        val listed =
            TestCrlSet()
                .set("BlockedSPKIs", list(sha256(leafKey.spki)))
                .record(sha256(rootKey.spki), byteArrayOf(0x11))
        val parsed = CrlSetFile.parse(listed.bytes())
        assertEquals(listOf<String?>("BlockedSPKIs"), parsed.hits(listOf(p[0], null, p[2]), 0))
    }

    @Test
    fun `serials compare as Chromium's CheckSerial does`() {
        val parent = sha256(intermediateKey.spki)
        val listed = TestCrlSet().record(parent, byteArrayOf(0x80.toByte(), 0x01), byteArrayOf(0x00))
        assertEquals(
            listOf<String?>("serials"),
            hits(listed, path(leafSerial = byteArrayOf(0x00, 0x80.toByte(), 0x01)))[0],
        )
        assertEquals(emptyList(), hits(listed, path(leafSerial = byteArrayOf(0x80.toByte(), 0x01)))[0])
        assertEquals(listOf<String?>("serials"), hits(listed, path(leafSerial = byteArrayOf(0x00)))[0])
        assertEquals(listOf<String?>("serials"), hits(listed, path(leafSerial = byteArrayOf(0x00, 0x00)))[0])
    }

    @Test
    fun `every clause that holds is one record id, each once`() {
        val p = path()
        val subject = sha256(TestCert.name("leaf.example"))
        val all =
            TestCrlSet()
                .set("BlockedSPKIs", list(sha256(leafKey.spki)))
                .set("BlockedInterceptionSPKIs", list(sha256(leafKey.spki)))
                .set("LimitedSubjects", "{\"${b64(subject)}\":[]}")
                .record(sha256(intermediateKey.spki), byteArrayOf(0x11), byteArrayOf(0x11))
        assertEquals(listOf<String?>("BlockedSPKIs", "LimitedSubjects", "serials"), hits(all, p)[0])
        // A one-certificate path: its only certificate is the terminal.
        assertEquals(listOf<String?>("BlockedSPKIs", "LimitedSubjects"), hits(all, p.subList(0, 1))[0])
    }
}
