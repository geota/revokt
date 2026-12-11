// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.onecrl

import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonValue
import dev.revokt.engine.parse.TestCert
import okio.ByteString.Companion.toByteString
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

/**
 * onecrl.md §2 "The records", read as Firefox reads them (`OneCrlSchemaTest`, fixtures (oc2) and (oc3) at the record
 * level; the sync-level halves are `OneCrlSyncTest`): each record an object with a string `id`, else the whole set is
 * rejected; at most one entry per record, issuer and serial before subject and key, with no fall back; strict padded
 * base64; nothing else read.
 */
class OneCrlSchemaTest {
    private val issuer = TestCert.name("Placeholder Issuing CA")
    private val subject = TestCert.name("Placeholder Subject")
    private val serial = byteArrayOf(0x00, 0x8f.toByte(), 0x12)
    private val keyHash = ByteArray(32) { it.toByte() }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun records(vararg json: String): List<JsonValue> =
        (Json.parse(json.joinToString(",", "[", "]").encodeToByteArray()) as JsonArray).items

    private fun read(vararg json: String): OneCrlRecords.Read.Entries =
        assertIs<OneCrlRecords.Read.Entries>(OneCrlRecords.read(records(*json)))

    private fun issuerSerial(
        id: String,
        issuerName: String = b64(issuer),
        serialNumber: String = b64(serial),
    ): String = """{"id":"$id","issuerName":"$issuerName","serialNumber":"$serialNumber"}"""

    private fun subjectKey(
        id: String,
        subjectName: String = b64(subject),
        pubKeyHash: String = b64(keyHash),
    ): String = """{"id":"$id","subject":"$subjectName","pubKeyHash":"$pubKeyHash"}"""

    @Test
    fun `fixture (oc2) one valid record beside records that give no entry gives the one entry, the others counted`() {
        val read =
            read(
                issuerSerial("valid"),
                """{"id":"neither","enabled":true}""",
                """{"id":"one-member","issuerName":"${b64(issuer)}"}""",
                """{"id":"one-of-each","issuerName":"${b64(issuer)}","pubKeyHash":"${b64(keyHash)}"}""",
                issuerSerial("undecodable", serialNumber = "not base64!"),
                issuerSerial("unpadded", serialNumber = b64(byteArrayOf(1, 2)).trimEnd('=')),
                subjectKey("short-hash", pubKeyHash = b64(keyHash.copyOf(31))),
            )
        assertEquals(1, read.set.size)
        assertEquals(6, read.skipped)
    }

    @Test
    fun `fixture (oc2) a chosen form that does not decode skips the record, with no fall back to the other form`() {
        val both =
            """{"id":"r","issuerName":"%%%%","serialNumber":"${b64(serial)}",""" +
                """"subject":"${b64(subject)}","pubKeyHash":"${b64(keyHash)}"}"""
        val read = read(both)
        assertEquals(0 to 1, read.set.size to read.skipped)
    }

    @Test
    fun `a form whose member is empty or not a string is not chosen, so the other form is`() {
        for (issuerName in listOf("\"\"", "null", "1", "true", "[]", "{}")) {
            val record =
                """{"id":"r","issuerName":$issuerName,"serialNumber":"${b64(serial)}",""" +
                    """"subject":"${b64(subject)}","pubKeyHash":"${b64(keyHash)}"}"""
            val read = read(record)
            assertEquals(1 to 0, read.set.size to read.skipped, issuerName)
        }
        // Neither form chosen: skipped.
        val read = read("""{"id":"r","issuerName":"","serialNumber":"","subject":"","pubKeyHash":""}""")
        assertEquals(0 to 1, read.set.size to read.skipped)
    }

    @Test
    fun `fixture (oc2) a record that is not an object or has no string id rejects the whole set`() {
        for (bad in listOf("1", "\"r\"", "null", "[]", """{"issuerName":"x"}""", """{"id":1}""", """{"id":null}""")) {
            val read = OneCrlRecords.read(records(issuerSerial("valid"), bad))
            assertIs<OneCrlRecords.Read.Rejected>(read, bad)
        }
        // The detail names the record, by its index.
        val second = assertIs<OneCrlRecords.Read.Rejected>(OneCrlRecords.read(records(issuerSerial("a"), "1")))
        assertEquals("record 1 is not an object", second.detail)
        // An empty id is a string id.
        assertEquals(1, read(issuerSerial("")).set.size)
    }

    @Test
    fun `a pubKeyHash gives an entry only at 32 bytes`() {
        for ((size, expected) in listOf(31 to (0 to 1), 32 to (1 to 0), 33 to (0 to 1))) {
            val read = read(subjectKey("r", pubKeyHash = b64(ByteArray(size) { it.toByte() })))
            assertEquals(expected, read.set.size to read.skipped, "$size bytes")
        }
    }

    @Test
    fun `fixture (oc3) enabled false, details and schema are not read`() {
        val read =
            read(
                """{"id":"r","enabled":false,"details":{"bug":"x"},"schema":1,""" +
                    """"issuerName":"${b64(issuer)}","serialNumber":"${b64(serial)}"}""",
            )
        assertEquals(1 to 0, read.set.size to read.skipped)
    }

    @Test
    fun `an empty collection gives an empty set`() {
        val read = assertIs<OneCrlRecords.Read.Entries>(OneCrlRecords.read(emptyList()))
        assertEquals(0 to 0, read.set.size to read.skipped)
    }

    @Test
    fun `base64 is RFC 4648 section 4 with canonical padding, as BASE64_STANDARD decodes it`() {
        for (n in 0..40) {
            val bytes = ByteArray(n) { (it * 37 + n).toByte() }
            val text = b64(bytes)
            if (n == 0) {
                assertNull(OneCrlRecords.decode(text), "the empty string is never a member")
            } else {
                assertEquals(bytes.toByteString(), OneCrlRecords.decode(text), text)
            }
        }
        assertEquals(byteArrayOf(-5, -1).toByteString(), OneCrlRecords.decode("+/8="))
        // Each end of each range of the alphabet.
        assertEquals(Base64.getDecoder().decode("AZaz09+/").toByteString(), OneCrlRecords.decode("AZaz09+/"))
        for (bad in listOf(
            "QQ", // unpadded
            "QQ=", // short padding
            "QQ===", // long padding
            "Q===", // a group of one symbol
            "QR==", // nonzero unused bits
            "QUJ=", // nonzero unused bits
            "QU=I", // padding inside
            "=QQ=",
            "-_8=", // the URL-safe alphabet
            "[[[[", // the character after each range of the alphabet
            "{{{{",
            "::::",
            "QQ==\n",
            " QQ==",
            "QQ==QQ==", // padding before the end
            "====",
        )) {
            assertNull(OneCrlRecords.decode(bad), bad)
        }
    }
}
