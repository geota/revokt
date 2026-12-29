// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.engine.parse.producer.ProducerCorpus
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** Spec §5.6, the precertificate TBS. */
class PrecertTbsTest {
    private fun of(vararg extensions: ByteArray): ByteArray? = PrecertTbs.of(TestSct.leaf(*extensions))?.tbs

    /** The TBS a certificate with only [extensions] has, written by the test's own DER writer. */
    private fun tbs(vararg extensions: ByteArray): ByteArray = TestCert(extensions = extensions.toList()).tbs

    /**
     * A Let's Encrypt certificate for an IP address and its precertificate, both as logged (revokt-corpus `ct-seed`,
     * `e194545d…` and `4bbdcfc8…`). The poison is the last extension there, so the expected TBS is cut out by hand.
     */
    @Test
    fun `the precertificate TBS is the logged precertificate's without its poison`() {
        val final = TestSct.parsed(ProducerCorpus.resource("certs/sct/certificate.der"))
        val logged = TestSct.parsed(ProducerCorpus.resource("certs/sct/precertificate.der"))
        val poison = logged.extensions("1.3.6.1.4.1.11129.2.4.3").single()
        assertEquals(logged.tbs.extensions.last(), poison)
        val fields =
            logged.tbsBytes.copyOfRange(
                4,
                logged.tbs.tail.wrapper!!
                    .start,
            )
        val kept =
            logged.tbsBytes.copyOfRange(
                logged.tbs.extensions
                    .first()
                    .tlv.start,
                poison.tlv.start,
            )
        val expected = TestDer.seq(fields, TestDer.tlv(0xa3, TestDer.seq(kept)))
        assertContentEquals(expected, PrecertTbs.of(final)?.tbs)
    }

    @Test
    fun `the SCT list goes from any position and the other extensions keep their order`() {
        val a = TestDer.extension("2.5.29.14", TestDer.tlv(0x04, TestDer.bytes(1, 2)))
        val b = TestDer.basicConstraints(ca = false)
        val list = TestSct.extension()
        assertContentEquals(tbs(a, b), of(list, a, b), "first")
        assertContentEquals(tbs(a, b), of(a, list, b), "in the middle")
        assertContentEquals(tbs(a, b), of(a, b, list), "last")
        assertContentEquals(tbs(), of(list), "alone: no [3] is left")
    }

    @Test
    fun `lengths shrink across every length form`() {
        val list = TestSct.extension()
        for (size in listOf(0, 90, 100, 110, 120, 130, 200, 220, 240, 260, 65_000, 65_350, 65_500, 65_536)) {
            val other = TestDer.extension("2.5.29.99", ByteArray(size))
            assertContentEquals(tbs(other), of(list, other), "an extension of $size bytes")
        }
    }

    @Test
    fun `unique ids and an extension with a non-minimal length stay as they are`() {
        val odd =
            TestDer.tlvWithLength(
                0x30,
                TestDer.bytes(0x81, 9),
                TestDer.oid("2.5.29.14") + TestDer.tlv(0x04, ByteArray(2)),
            )
        val ids = TestDer.tlv(0x81, TestDer.bytes(0, 1)) + TestDer.tlv(0x82, TestDer.bytes(0, 2))
        val leaf = TestCert(uniqueIds = ids, extensions = listOf(TestSct.extension(), odd))
        val expected = TestCert(uniqueIds = ids, extensions = listOf(odd)).tbs
        assertContentEquals(expected, PrecertTbs.of(TestSct.parsed(leaf.der))?.tbs)
    }

    @Test
    fun `non-minimal lengths around the extensions are written anew`() {
        val list = TestSct.extension()
        val other = TestDer.basicConstraints(ca = false)
        val long = { tag: Int, content: ByteArray ->
            TestDer.tlvWithLength(tag, TestDer.bytes(0x83, 0, content.size shr 8, content.size and 0xff), content)
        }
        val leaf =
            TestCert(
                extensions = listOf(list, other),
                extensionsWrapper = { long(0xa3, long(0x30, TestDer.concat(*it.toTypedArray()))) },
            )
        assertContentEquals(tbs(other), PrecertTbs.of(TestSct.parsed(leaf.der))?.tbs)
    }

    @Test
    fun `there is none without exactly one SCT list or with skipped bytes`() {
        val list = TestSct.extension()
        assertNotNull(of(list))
        assertNull(of(), "no extensions")
        assertNull(of(TestDer.basicConstraints(ca = false)), "no SCT list")
        assertNull(of(list, list), "two")
        val trailing = TestDer.seq(TestDer.oid(Oid.SCT_LIST), TestDer.tlv(0x04), TestDer.bytes(5, 0))
        assertNull(of(trailing), "bytes after extnValue")
    }
}
