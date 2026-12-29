// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import dev.revokt.engine.ct.CtLogFixtures.b64
import dev.revokt.engine.ct.CtLogFixtures.json
import dev.revokt.engine.ct.CtLogFixtures.members
import dev.revokt.engine.ct.CtLogFixtures.sha256
import dev.revokt.engine.ct.CtLogFixtures.spki
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.producer.ExternalCorpus
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** ct-logs.md "Records" and "Which logs count" ([CtLogRecords]). */
internal class CtLogRecordsTest {
    private val key = spki()

    private fun read(vararg records: String): CtLogRecords.Read =
        CtLogRecords.read(records.map { Json.parse(it.encodeToByteArray()) as JsonObject })

    private fun logs(vararg records: String): CtLogList =
        assertIs<CtLogRecords.Read.Logs>(read(*records), "${read(*records)}").list

    private fun rejected(
        why: String,
        vararg records: String,
    ) {
        val read = read(*records)
        assertTrue(why in assertIs<CtLogRecords.Read.Rejected>(read, "$why: $read").detail, "$why: $read")
    }

    /** The record of [spki], its `logID` its hash, so only the key itself can be refused. */
    private fun keyed(spki: ByteArray): String = json("a", members(spki))

    @Test
    fun `fixture (ct2) a record gives its log, by the hash of its key`() {
        val other = spki()
        val list =
            logs(
                json("a", members(key, "Operator A")),
                json("b", members(other, "Operator B") + ("tiled" to "false") + ("mmd" to "60") + ("url" to "7")),
            )
        assertEquals(setOf(sha256(key).toByteString(), sha256(other).toByteString()), list.logs.keys)
        val a = list.logs.getValue(sha256(key).toByteString())
        assertEquals(
            listOf<Any>(key.toByteString(), "Operator A", true, true),
            listOf(a.spki, a.operator, a.tiled, a.p256),
        )
        val b = list.logs.getValue(sha256(other).toByteString())
        assertEquals(listOf<Any>("Operator B", false), listOf(b.operator, b.tiled))
    }

    @Test
    fun `fixture (ct2) a log counts only when admissible and crlite_enrolled are both true`() {
        for ((admissible, enrolled) in listOf(true to true, true to false, false to true, false to false)) {
            val list =
                logs(
                    json("a", members(key) + ("admissible" to "$admissible") + ("crlite_enrolled" to "$enrolled")),
                )
            assertEquals(if (admissible && enrolled) 1 else 0, list.logs.size, "$admissible $enrolled")
        }
    }

    @Test
    fun `fixture (ct2) a missing or mistyped field refuses the changeset, and only tiled may be absent`() {
        val good = members(key)
        assertEquals(
            false,
            logs(json("a", good - "tiled"))
                .logs.values
                .single()
                .tiled,
        )
        for (name in good.keys) {
            val wrong = if (good.getValue(name).startsWith("\"")) "true" else "\"true\""
            for (value in listOf("null", "1", "[]", wrong)) {
                rejected(name, json("b", members(spki())), json("a", good + (name to value)))
            }
            if (name != "tiled") rejected(name, json("a", good - name))
        }
        // A log that does not count is held to the same rules.
        rejected("operator", json("a", good + ("crlite_enrolled" to "false") - "operator"))
    }

    @Test
    fun `fixture (ct2) a record with no string id refuses the changeset, a tombstone's too`() {
        for (id in listOf(null, "null", "7")) {
            val fields = members(key) + ("deleted" to "true") + listOfNotNull(id?.let { "id" to it })
            val record = fields.entries.joinToString(",", "{", "}") { (k, v) -> "\"$k\":$v" }
            rejected("id", record)
            rejected("id", json("b", members(spki())), record)
        }
    }

    @Test
    fun `fixture (ct2) no record refuses the changeset`() {
        rejected("no records")
    }

    @Test
    fun `fixture (ct2) a logID that is not the hash of its key refuses the changeset`() {
        val hash = sha256(key)
        for (bytes in listOf(sha256(spki()), hash.copyOf(31), hash + 0, ByteArray(0))) {
            rejected("logID", json("a", members(key) + ("logID" to "\"${b64(bytes)}\"")))
        }
        // One spelling: no padding dropped, no base64url.
        rejected("logID", json("a", members(key) + ("logID" to "\"${b64(hash).trimEnd('=')}\"")))
        rejected("key", json("a", members(key) + ("key" to "\"${b64(key)}\\n\"")))
    }

    @Test
    fun `fixture (ct2) a logID that appears twice refuses the changeset, counting or not`() {
        rejected("twice", json("a", members(key)), json("b", members(key, "Operator B")))
        rejected("twice", json("a", members(key) + ("admissible" to "false")), json("b", members(key)))
    }

    @Test
    fun `fixture (ct2) a key that is not exactly one well-formed SPKI refuses the changeset`() {
        val body = key.copyOfRange(2, key.size)
        val rsa = "300d06092a864886f70d0101010500".decodeHex().toByteArray()
        val cases =
            mapOf(
                "empty" to ByteArray(0),
                "cut" to key.copyOf(key.size - 1),
                "a byte after it" to key + 0,
                "two keys" to key + key,
                "a long-form length" to byteArrayOf(0x30, 0x81.toByte(), 0x59) + body,
                "a third element" to TestDer.tlv(0x30, body + byteArrayOf(0x05, 0x00)),
                "no BIT STRING" to TestDer.tlv(0x30, rsa),
                "an empty BIT STRING" to TestDer.tlv(0x30, rsa + byteArrayOf(0x03, 0x00)),
                "a certificate-like SEQUENCE" to TestDer.tlv(0x30, TestDer.tlv(0x30, ByteArray(0)) + rsa),
            )
        for ((what, bytes) in cases) {
            val read = read(keyed(bytes))
            assertTrue("key" in assertIs<CtLogRecords.Read.Rejected>(read, what).detail, what)
        }
    }

    @Test
    fun `fixture (ct2) a key that names P-256 must be the 91-byte uncompressed form`() {
        val header = key.copyOf(26)
        assertEquals("3059301306072a8648ce3d020106082a8648ce3d030107034200", header.toByteString().hex())
        val algorithm = key.copyOfRange(2, 23)
        val point = key.copyOfRange(27, 91)

        fun form(content: ByteArray): ByteArray = TestDer.tlv(0x30, algorithm + TestDer.tlv(0x03, content))
        assertTrue(key.contentEquals(form(byteArrayOf(0, 4) + point)))
        val x = point.copyOf(32)
        val ecdh =
            TestDer.tlv(
                0x30,
                "301006052b8104010c".decodeHex().toByteArray().copyOfRange(2, 9).let { oid ->
                    TestDer.tlv(0x30, oid + key.copyOfRange(13, 23))
                } + key.copyOfRange(23, 91),
            )
        val cases =
            mapOf(
                "compressed" to form(byteArrayOf(0, 2) + x),
                "hybrid" to form(byteArrayOf(0, 6) + point),
                "one byte short" to form(byteArrayOf(0, 4) + point.copyOf(63)),
                "one byte long" to form(byteArrayOf(0, 4) + point + 0),
                "id-ecDH" to ecdh,
            )
        for ((what, bytes) in cases) {
            val read = read(keyed(bytes))
            assertTrue("P-256" in assertIs<CtLogRecords.Read.Rejected>(read, what).detail, "$what: $read")
        }
    }

    @Test
    fun `fixture (ct2) a key of another type loads as one whose signatures cannot be checked`() {
        val p384 = spki("secp384r1")
        val mlDsa =
            checkNotNull(javaClass.getResourceAsStream("/dev/revokt/engine/parse/oracle/ml-dsa-44-spki.der"))
                .use { it.readBytes() }
        // An algorithm revokt has no name for: 1.3.9999.1 and an arbitrary key.
        val unknown = TestDer.tlv(0x30, "300606042bce0f01".decodeHex().toByteArray() + byteArrayOf(3, 3, 0, 1, 2))
        for (spki in listOf(p384, mlDsa, unknown)) {
            val list = logs(json("a", members(spki)), json("b", members(key)))
            assertEquals(false, list.logs.getValue(sha256(spki).toByteString()).p256)
            assertEquals(true, list.logs.getValue(sha256(key).toByteString()).p256)
        }
    }

    @Test
    fun `fixture (ct2) corpus Mozilla's collection of 2026-10-25 reads, and its four un-enrolled logs do not count`() {
        val corpus = ExternalCorpus.dir ?: return println("ct-logs: no large corpus on this run (-Prevokt.corpus)")
        val changeset = Json.parse(File(corpus, "ct-seed/ct-logs.json").readBytes()) as JsonObject
        assertEquals(1_792_002_263_015, (changeset["timestamp"] as JsonInteger).toLongOrNull())
        val records = (changeset["changes"] as JsonArray).items.map { it as JsonObject }
        assertEquals(85, records.size)
        val list = assertIs<CtLogRecords.Read.Logs>(CtLogRecords.read(records)).list
        assertEquals(81, list.logs.size)
        assertTrue(list.logs.values.all { it.p256 })
        val left =
            records
                .map { (it["logID"] as JsonString).value to (it["description"] as JsonString).value }
                .filter { (id, _) -> list.logs.keys.none { it.base64() == id } }
                .map { it.second }
        assertEquals(4, left.size, "$left")
        assertEquals(2, left.count { it.startsWith("Bogus ") }, "$left")
    }
}
