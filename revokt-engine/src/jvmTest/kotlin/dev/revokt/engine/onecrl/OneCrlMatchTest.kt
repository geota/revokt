// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.onecrl

import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.Cert
import dev.revokt.engine.walker.WalkerCerts
import okio.ByteString.Companion.toByteString
import java.util.Base64
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * onecrl.md §2 "A OneCRL hit" (`OneCrlMatchTest`): a record hits a certificate when its `issuerName` and `serialNumber`
 * bytes equal the certificate's `rawIssuer` and `rawSerial`, or its `subject` and `pubKeyHash` bytes equal its
 * `rawSubject` and `SHA-256(rawSpki)`, exactly: no name canonicalisation, the serial's sign byte and leading zeros kept;
 * every certificate of a path is tested, the anchor included. Fixture (oc6) over Firefox's bundled list waits for its
 * corpus entry; [`every record hits the certificate built for it and none after a one-byte change`] is its synthetic
 * counterpart.
 */
class OneCrlMatchTest {
    private val leafKey = WalkerCerts.rsaKey()
    private val intermediateKey = WalkerCerts.rsaKey()
    private val rootKey = WalkerCerts.ecKey()

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun sha256(bytes: ByteArray): ByteArray = bytes.toByteString().sha256().toByteArray()

    private fun cert(
        subject: ByteArray,
        issuer: ByteArray,
        spki: ByteArray,
        serial: ByteArray,
    ): Cert =
        WalkerCerts.cert(
            TestCert(serial = TestDer.tlv(0x02, serial), issuer = issuer, subject = subject, spki = spki).der,
        )

    private val leafName = TestCert.name("leaf.example")
    private val intermediateName = TestCert.name("Placeholder Intermediate")
    private val rootName = TestCert.name("Placeholder Root")

    private val path: List<Cert> =
        listOf(
            cert(leafName, intermediateName, leafKey.spki, byteArrayOf(0x11)),
            cert(intermediateName, rootName, intermediateKey.spki, byteArrayOf(0x00, 0x80.toByte())),
            cert(rootName, rootName, rootKey.spki, byteArrayOf(0x33)),
        )

    private fun issuerSerial(
        id: String,
        issuer: ByteArray,
        serial: ByteArray,
    ): String = """{"id":"$id","issuerName":"${b64(issuer)}","serialNumber":"${b64(serial)}"}"""

    private fun subjectKey(
        id: String,
        subject: ByteArray,
        keyHash: ByteArray,
    ): String = """{"id":"$id","subject":"${b64(subject)}","pubKeyHash":"${b64(keyHash)}"}"""

    private fun set(vararg records: String): OneCrlSet {
        val items = (Json.parse(records.joinToString(",", "[", "]").encodeToByteArray()) as JsonArray).items
        return assertIs<OneCrlRecords.Read.Entries>(OneCrlRecords.read(items)).set
    }

    private fun hits(set: OneCrlSet): List<List<String?>> = path.indices.map { set.hits(path, it) }

    @Test
    fun `an issuer-and-serial record hits the certificate with those exact bytes, the anchor included`() {
        for ((i, c) in path.withIndex()) {
            val expected = List(path.size) { if (it == i) listOf<String?>("r") else emptyList() }
            assertEquals(expected, hits(set(issuerSerial("r", c.issuerRaw, c.serial))), "certificate $i")
        }
    }

    @Test
    fun `a subject-and-key record hits the certificate whose subject and SPKI TLV hash match, the anchor included`() {
        for ((i, c) in path.withIndex()) {
            val expected = List(path.size) { if (it == i) listOf<String?>("r") else emptyList() }
            assertEquals(expected, hits(set(subjectKey("r", c.subjectRaw, sha256(c.spki)))), "certificate $i")
        }
        // The hash is over the SPKI TLV, not its contents nor the certificate.
        val leaf = path[0]
        val contents = leaf.spki.copyOfRange(4, leaf.spki.size)
        assertEquals(
            List(path.size) { emptyList<String?>() },
            hits(
                set(
                    subjectKey("a", leaf.subjectRaw, sha256(contents)),
                    subjectKey("b", leaf.subjectRaw, sha256(leaf.der)),
                ),
            ),
        )
    }

    @Test
    fun `the serial's sign byte and leading zeros are kept`() {
        val intermediate = path[1]
        // Its serial is 00 80: without the sign byte, or with another leading zero, it is another serial.
        val none = List(path.size) { emptyList<String?>() }
        assertEquals(none, hits(set(issuerSerial("r", intermediate.issuerRaw, byteArrayOf(0x80.toByte())))))
        assertEquals(none, hits(set(issuerSerial("r", intermediate.issuerRaw, byteArrayOf(0, 0, 0x80.toByte())))))
        // A negative serial is matched as encoded too.
        val negative = cert(leafName, intermediateName, leafKey.spki, byteArrayOf(0xff.toByte(), 0x01))
        val set = set(issuerSerial("n", intermediateName, byteArrayOf(0xff.toByte(), 0x01)))
        assertEquals(listOf<String?>("n"), set.hits(listOf(negative), 0))
    }

    @Test
    fun `names are compared as bytes, with no canonicalisation`() {
        val leaf = path[0]
        // The same name as a PrintableString, and with the CN's case changed: a canonicaliser would equate them.
        val printable =
            TestDer.seq(
                TestDer.tlv(
                    0x31,
                    TestDer.seq(TestDer.oid("2.5.4.3"), TestDer.tlv(0x13, TestDer.ascii("Placeholder Intermediate"))),
                ),
            )
        val upper = TestCert.name("PLACEHOLDER INTERMEDIATE")
        val none = List(path.size) { emptyList<String?>() }
        assertEquals(none, hits(set(issuerSerial("p", printable, leaf.serial), issuerSerial("u", upper, leaf.serial))))
        assertEquals(none, hits(set(subjectKey("p", printable, sha256(path[1].spki)))))
        // The Name TLV, not its contents.
        val contents = leaf.issuerRaw.copyOfRange(2, leaf.issuerRaw.size)
        assertEquals(none, hits(set(issuerSerial("c", contents, leaf.serial))))
    }

    @Test
    fun `fixture (oc3) a record with both forms is an issuer-and-serial entry only`() {
        val leaf = path[0]
        val both =
            """{"id":"both","issuerName":"${b64(intermediateName)}","serialNumber":"${b64(byteArrayOf(0x7f))}",""" +
                """"subject":"${b64(leaf.subjectRaw)}","pubKeyHash":"${b64(sha256(leaf.spki))}"}"""
        // The leaf matches its subject and key, not its issuer and serial: no hit.
        assertEquals(List(path.size) { emptyList<String?>() }, hits(set(both)))
    }

    @Test
    fun `every record that hits a certificate is reported, issuer and serial first`() {
        val leaf = path[0]
        val set =
            set(
                subjectKey("k", leaf.subjectRaw, sha256(leaf.spki)),
                issuerSerial("s2", leaf.issuerRaw, leaf.serial),
                issuerSerial("s1", leaf.issuerRaw, leaf.serial),
            )
        assertEquals(listOf<String?>("s2", "s1", "k"), set.hits(path, 0))
        assertEquals(3, set.size)
    }

    @Test
    fun `every record hits the certificate built for it and none after a one-byte change`() {
        // The synthetic counterpart of fixture (oc6): random names, serials and keys, half of each form.
        val random = Random(523)
        repeat(200) { n ->
            val issuer = TestCert.name("Placeholder CA ${random.nextInt()}")
            val subject = TestCert.name("placeholder-$n.example")
            val serial = random.nextBytes(1 + random.nextInt(20)).also { if (n % 3 == 0) it[0] = 0 }
            val key = if (n % 2 == 0) WalkerCerts.rsaKey() else WalkerCerts.ecKey()
            val built = cert(subject, issuer, key.spki, serial)
            val record =
                if (n % 2 == 0) issuerSerial("r$n", issuer, serial) else subjectKey("r$n", subject, sha256(key.spki))
            val set = set(record)
            assertEquals(listOf<String?>("r$n"), set.hits(listOf(built), 0), record)
            val flipped =
                if (n % 2 == 0) {
                    listOf(
                        cert(subject, flip(issuer, random), key.spki, serial),
                        cert(subject, issuer, key.spki, flip(serial, random)),
                    )
                } else {
                    listOf(
                        cert(flip(subject, random), issuer, key.spki, serial),
                        cert(subject, issuer, flip(key.spki, random), serial),
                    )
                }
            for (c in flipped) assertEquals(emptyList(), set.hits(listOf(c), 0), record)
        }
    }

    /** [bytes] with one byte of the last 8 changed, so a TLV keeps parsing: a printable name byte or a key byte. */
    private fun flip(
        bytes: ByteArray,
        random: Random,
    ): ByteArray {
        val copy = bytes.copyOf()
        val i = copy.size - 1 - random.nextInt(minOf(copy.size, 8))
        copy[i] = (copy[i].toInt() xor 0x01).toByte()
        return copy
    }
}
