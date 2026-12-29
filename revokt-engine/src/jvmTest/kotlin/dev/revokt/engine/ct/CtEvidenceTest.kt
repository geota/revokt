// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import dev.revokt.CtUnjudged
import dev.revokt.VerifyResult
import dev.revokt.engine.ct.SctFixtures.Log
import dev.revokt.engine.ct.SctFixtures.NOW
import dev.revokt.engine.ct.SctFixtures.Scripted
import dev.revokt.engine.ct.SctFixtures.Sig
import dev.revokt.engine.ct.SctFixtures.leaf
import dev.revokt.engine.ct.SctFixtures.onPath
import dev.revokt.engine.ct.SctFixtures.sct
import dev.revokt.engine.ct.SctFixtures.sha256
import dev.revokt.engine.ct.SctFixtures.validity
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.parse.PrecertTbs
import dev.revokt.engine.parse.SctReader
import dev.revokt.engine.parse.SctSignedData
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.parse.producer.ProducerCorpus
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.verify.JcaSignatureVerifier
import okio.ByteString.Companion.toByteString
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Spec §5.7 "The policy" and "What is known", over whole leaves and paths. */
class CtEvidenceTest {
    private val verifier = Scripted()
    private val issuer = onPath("issuer")
    private val path = listOf(onPath("leaf"), issuer, onPath("root"))

    private fun evidence(
        leaf: ParsedCertificate,
        tls: ByteArray? = null,
        path: List<PathMatchCertificate?> = this.path,
        budget: Int = SctJudge.SIGNATURE_CHECKS,
    ) = CtEvidence.of(leaf, path, tls, SctJudge(SctFixtures.list, NOW, SctSignatures(verifier, leaf.sha256()), budget))

    private fun list(vararg scts: ByteArray) = TestSct.list(*scts)

    private fun embedded(
        vararg logs: Log,
        days: Int = 90,
    ) = evidence(leaf(logs.mapIndexed { i, log -> sct(log, nonce = i) }, days))

    private fun tls(vararg logs: Log) =
        evidence(leaf(null), list(*logs.mapIndexed { i, log -> sct(log, nonce = i) }.toTypedArray()))

    @Test
    fun `two logs of two operators meet the policy, and neither two of one nor one log twice does`() {
        for (met in listOf(embedded(Log.A1, Log.B1), tls(Log.A1, Log.B1), embedded(Log.A1, Log.A2, Log.B2))) {
            assertTrue(met.met && met.couldMeet)
            assertEquals(emptySet(), met.unjudged)
        }
        for (not in listOf(
            embedded(Log.A1),
            embedded(Log.A1, Log.A2, Log.A3),
            embedded(Log.A1, Log.A1),
            embedded(Log.A1, Log.UNKNOWN),
            tls(Log.B1),
            tls(Log.A1, Log.A2, Log.A3),
            tls(Log.B1, Log.B1),
        )) {
            assertFalse(not.met || not.couldMeet)
        }
    }

    @Test
    fun `a certificate valid for more than 180 days needs three embedded logs`() {
        assertTrue(embedded(Log.A1, Log.B1, days = 180).met)
        assertFalse(embedded(Log.A1, Log.B1, days = 181).couldMeet)
        assertFalse(embedded(Log.A1, Log.B1, Log.B1, days = 181).couldMeet)
        assertTrue(embedded(Log.A1, Log.B1, Log.B2, days = 181).met)
        val long = leaf(null, days = 398)
        assertTrue(evidence(long, list(sct(Log.A1), sct(Log.B1))).met, "SCTs from the TLS extension need two")
    }

    @Test
    fun `180 days is counted to the second, and dates that say nothing need three logs`() {
        val from = NOW / 1_000
        val limit = 180L * 24 * 60 * 60

        fun needed(validity: ByteArray) = CtEvidence.embeddedLogs(leaf(null, validity = validity).tbs.validity)
        assertEquals(2, needed(validity(from, from + limit)))
        assertEquals(3, needed(validity(from, from + limit + 1)))
        assertEquals(2, needed(validity(from, from)))
        assertEquals(3, needed(validity(from, from - 1)))
        val good = TestDer.tlv(0x18, TestDer.ascii("20270101000000Z"))
        val unreadable = TestDer.tlv(0x18, TestDer.ascii("20279901000000Z"))
        assertEquals(2, needed(TestDer.seq(good, good)))
        assertEquals(3, needed(TestDer.seq(unreadable, good)))
        assertEquals(3, needed(TestDer.seq(good, unreadable)))
    }

    @Test
    fun `embedded SCTs and those from the TLS extension are never added up`() {
        val one = leaf(listOf(sct(Log.A1)))
        assertFalse(evidence(one, list(sct(Log.B1))).couldMeet)
        assertTrue(evidence(one, list(sct(Log.A1), sct(Log.B1))).met)
    }

    @Test
    fun `unjudged SCTs are asked about together with the good ones`() {
        val both = listOf(sct(Log.ODD_KEY), sct(Log.B1, Sig.THROWS))
        val evidence = evidence(leaf(both))
        assertEquals(false to true, evidence.met to evidence.couldMeet)
        assertEquals(setOf(CtUnjudged.LOG_KEY, CtUnjudged.VERIFIER), evidence.unjudged)
        assertEquals(listOf<String?>("scripted"), evidence.failures.map { it.error })
        for (alone in both) assertFalse(evidence(leaf(listOf(alone))).couldMeet)
        // One of each list is still too few.
        assertFalse(evidence(leaf(both.take(1)), list(both[1])).couldMeet)
    }

    @Test
    fun `both failures of the verifier are kept, in order, under one reason`() {
        val evidence = evidence(leaf(listOf(sct(Log.A1, Sig.UNSUPPORTED))), list(sct(Log.B1, Sig.THROWS)))
        assertEquals(setOf(CtUnjudged.VERIFIER), evidence.unjudged)
        assertEquals(
            listOf(VerifyResult.UNSUPPORTED to null, VerifyResult.INVALID to "scripted"),
            evidence.failures.map { it.result to it.error },
        )
    }

    @Test
    fun `an SCT from the TLS extension is checked over the leaf's own bytes`() {
        val leaf = leaf(null)
        val scts = list(sct(Log.A1), sct(Log.B1))
        assertTrue(evidence(leaf, scts).met)
        val signed =
            assertNotNull(SctReader.read(scts)).map { SctSignedData.tls(assertNotNull(it.sct), leaf).toByteString() }
        assertEquals(signed, verifier.calls.map { it.message })
    }

    @Test
    fun `the answers kept for one leaf are refused for the same certificate with another serial`() {
        val der = ProducerCorpus.resource("certs/letsencrypt.org-1.der")
        val leaf = TestSct.parsed(der)
        val serial = leaf.rawSerial().toByteString()
        val at = der.toByteString().indexOf(serial) + serial.size - 1
        val changed = TestSct.parsed(der.copyOf().also { it[at] = (it[at] + 1).toByte() })
        assertNotEquals(serial, changed.rawSerial().toByteString())
        val issuer = TestSct.parsed(ProducerCorpus.resource("certs/letsencrypt.org-2.der")).rawSpki().toByteString()
        val path = listOf(null, SctFixtures.OnPath(issuer.sha256()))

        fun judge(of: ParsedCertificate) =
            SctJudge(SctFixtures.realLogs(), NOW, SctSignatures(JcaSignatureVerifier(), of.sha256()))
        val shared = judge(leaf)
        assertTrue(CtEvidence.of(leaf, path, null, shared).met)
        assertFailsWith<IllegalStateException> { CtEvidence.of(changed, path, null, shared) }
        assertFalse(CtEvidence.of(changed, path, null, judge(changed)).met)
    }

    @Test
    fun `an SCT unjudged beside enough good ones changes nothing but the reasons`() {
        val evidence = evidence(leaf(listOf(sct(Log.A1), sct(Log.B1), sct(Log.ODD_KEY))))
        assertTrue(evidence.met)
        assertEquals(setOf(CtUnjudged.LOG_KEY), evidence.unjudged)
    }

    @Test
    fun `the issuer is the second certificate of the path`() {
        val scts = leaf(listOf(sct(Log.A1), sct(Log.B1)))
        assertTrue(evidence(scts).met)
        val precert = assertNotNull(PrecertTbs.of(scts)).tbs
        val signed =
            assertNotNull(SctReader.embedded(scts)).items.map {
                SctSignedData.embedded(assertNotNull(it.sct), issuer.spkiHash, precert).toByteString()
            }
        assertEquals(signed, verifier.calls.map { it.message })
        val unread = evidence(scts, path = listOf(path[0], null, path[2]))
        assertEquals(false to true, unread.met to unread.couldMeet)
        assertEquals(setOf(CtUnjudged.ISSUER), unread.unjudged)
        val alone = evidence(scts, path = path.take(1))
        assertFalse(alone.couldMeet)
        assertEquals(emptySet(), alone.unjudged)
        assertTrue(evidence(leaf(null), list(sct(Log.A1), sct(Log.B1)), path.take(1)).met)
    }

    /** [signature] with n - s for s: other bytes, and as valid. */
    private fun negated(signature: ByteArray): ByteArray {
        val r = signature.copyOfRange(2, 4 + signature[3])
        val s = BigInteger(signature.copyOfRange(r.size + 4, signature.size))
        return TestDer.seq(r, TestDer.tlv(0x02, (P256_ORDER - s).toByteArray()))
    }

    @Test
    fun `a signature written a second way is no second log`() {
        val leaf = leaf(null)
        val generator = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val keys = List(2) { generator.generateKeyPair() }
        val logs = keys.map { it.public.encoded.toByteString() }

        fun item(
            log: Int,
            signature: ByteArray,
        ) = TestSct.item(timestamp = NOW, signature = signature, logId = logs[log].sha256().toByteArray())

        fun signed(log: Int): ByteArray {
            val unsigned = assertNotNull(SctReader.read(list(item(log, ByteArray(8))))).single()
            val message = SctSignedData.tls(assertNotNull(unsigned.sct), leaf)
            return Signature.getInstance("SHA256withECDSA").run {
                initSign(keys[log].private)
                update(message)
                sign()
            }
        }
        val listed = logs.mapIndexed { n, spki -> spki.sha256() to CtLog(spki, "Operator $n", false, p256 = true) }

        fun judged(vararg items: ByteArray): CtEvidence {
            val signatures = SctSignatures(JcaSignatureVerifier(), leaf.sha256())
            return CtEvidence.of(leaf, path, list(*items), SctJudge(CtLogList(listed.toMap()), NOW, signatures))
        }
        val first = signed(0)
        val again = negated(first)
        assertNotEquals(first.toByteString(), again.toByteString())
        assertTrue(judged(item(0, again), item(1, signed(1))).met, "it verifies")
        assertFalse(judged(item(0, first), item(0, again)).couldMeet)
    }

    @Test
    fun `each list has its own budget`() {
        val spent = List(32) { sct(Log.A1, Sig.INVALID, nonce = it) }
        val good = listOf(sct(Log.A1), sct(Log.B1))
        val evidence = evidence(leaf(spent + good), list(*good.toTypedArray()))
        assertTrue(evidence.met)
        assertEquals(setOf(CtUnjudged.BUDGET), evidence.unjudged)
        val hidden = evidence(leaf(spent + good))
        assertEquals(false to true, hidden.met to hidden.couldMeet)
        val behindTls = evidence(leaf(good), list(*(spent + good).toTypedArray()))
        assertTrue(behindTls.met)
    }

    @Test
    fun `a list that is ignored counts for nothing`() {
        val good = arrayOf(sct(Log.A1), sct(Log.B1))
        assertFalse(evidence(leaf(null), list(*good) + 0).couldMeet)
        assertFalse(evidence(leaf(null), ByteArray(0)).couldMeet)
        assertFalse(evidence(leaf(null)).couldMeet)
    }

    @Test
    fun `real certificates meet the policy under their own issuer and no other`() {
        fun certificate(name: String) = TestSct.parsed(ProducerCorpus.resource("certs/$name.der"))
        val keys = SctFixtures.realLogs()
        for (site in listOf("letsencrypt.org", "www.mozilla.org")) {
            val leaf = certificate("$site-1")

            fun under(parent: String): CtEvidence {
                val hash = certificate(parent).rawSpki().toByteString().sha256()
                val judge = SctJudge(keys, NOW, SctSignatures(JcaSignatureVerifier(), leaf.sha256()))
                return CtEvidence.of(leaf, listOf(null, SctFixtures.OnPath(hash)), null, judge)
            }
            assertTrue(under("$site-2").met, site)
            assertFalse(under("$site-3").couldMeet, site)
        }
    }

    private companion object {
        /** The order of P-256's group. */
        val P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    }
}
