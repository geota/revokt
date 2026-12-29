// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import dev.revokt.CtUnjudged
import dev.revokt.VerifyResult
import dev.revokt.engine.ct.SctFixtures.Log
import dev.revokt.engine.ct.SctFixtures.NOW
import dev.revokt.engine.ct.SctFixtures.Scripted
import dev.revokt.engine.ct.SctFixtures.Sig
import dev.revokt.engine.ct.SctFixtures.list
import dev.revokt.engine.ct.SctFixtures.logs
import dev.revokt.engine.ct.SctFixtures.sct
import dev.revokt.engine.parse.SctReader
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.walker.SignatureMemo
import dev.revokt.engine.walker.lruMap
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** Spec §5.7 "Each SCT": its nine lines, their order, the budget, and one answer per signature. */
class SctJudgeTest {
    private val verifier = Scripted()
    private val leaf = "the leaf".encodeToByteArray().toByteString().sha256()
    private val key = SctIssuer.Key("the issuer".encodeToByteArray().toByteString().sha256())

    private fun items(scts: List<ByteArray>) = assertNotNull(SctReader.read(TestSct.list(*scts.toTypedArray())))

    /** Judges [scts] as embedded ones. An answer is a log's name, a reason or `-`. */
    private fun embedded(
        scts: List<ByteArray>,
        issuer: SctIssuer = key,
        signatures: SctSignatures = SctSignatures(verifier, leaf),
        budget: Int = SctJudge.SIGNATURE_CHECKS,
    ): List<String> =
        SctJudge(list, NOW, signatures, budget)
            .embedded(items(scts), issuer) { sct, hash -> sct.logId.toByteArray() + hash.toByteArray() }
            .map(::text)

    private fun tls(
        scts: List<ByteArray>,
        signatures: SctSignatures = SctSignatures(verifier, leaf),
    ): List<String> = SctJudge(list, NOW, signatures).tls(items(scts)) { it.logId.toByteArray() }.map(::text)

    private fun text(answer: SctAnswer): String =
        when (answer) {
            is SctAnswer.Good -> {
                logs.entries
                    .single { it.value === answer.log }
                    .key.name
            }

            is SctAnswer.Unjudged -> {
                answer.reason.name
            }

            SctAnswer.Ignored -> {
                IGNORED
            }
        }

    @Test
    fun `a verified SCT is good under its own log, whatever the delivery`() {
        val all = listOf(Log.A1, Log.A2, Log.A3, Log.B1, Log.B2)
        assertEquals(all.map { it.name }, embedded(all.map { sct(it) }))
        assertEquals(all.map { it.name }, tls(all.map { sct(it) }))
        val ecdsaSha256 = TestDer.seq(TestDer.oid("1.2.840.10045.4.3.2")).toByteString()
        assertEquals(setOf(ecdsaSha256), verifier.calls.map { it.sigAlg }.toSet())
        assertEquals((all + all).map { it.spki }, verifier.calls.map { it.spki })
        val signed = all.map { it.id.hex() + key.spkiHash.hex() } + all.map { it.id.hex() }
        assertEquals(signed, verifier.calls.map { it.message.hex() })
    }

    @Test
    fun `the signature decides, and only an answer of no counts for nothing`() {
        val scts = Sig.entries.map { sct(Log.A1, it) }
        assertEquals(listOf("A1", IGNORED, "VERIFIER", "VERIFIER"), embedded(scts))
        assertEquals(listOf("A1", IGNORED, "VERIFIER", "VERIFIER"), tls(scts))
        val failures =
            SctJudge(list, NOW, SctSignatures(verifier, leaf))
                .tls(items(scts)) { ByteArray(0) }
                .mapNotNull { (it as? SctAnswer.Unjudged)?.failure }
        assertEquals(listOf(VerifyResult.UNSUPPORTED, VerifyResult.INVALID), failures.map { it.result })
        assertEquals(listOf(null, "scripted"), failures.map { it.error })
    }

    /** One line of §5.7 on its own: the parts of an SCT it breaks and what it then is. */
    private class Line(
        val number: Int,
        val answer: String,
        val log: Log? = null,
        val version: Int = 0,
        val timestamp: Long = NOW,
        val leafIndex: Boolean = true,
        val algorithms: ByteArray = TestDer.bytes(4, 3),
        val issuer: SctIssuer? = null,
    )

    private val lines =
        listOf(
            Line(2, IGNORED, version = 1),
            Line(3, IGNORED, log = Log.UNKNOWN),
            Line(4, IGNORED, timestamp = NOW + 1),
            Line(4, IGNORED, timestamp = -1),
            Line(4, IGNORED, leafIndex = false),
            Line(4, IGNORED, issuer = SctIssuer.None),
            Line(5, "LOG_KEY", log = Log.ODD_TILED),
            Line(6, IGNORED, algorithms = TestDer.bytes(5, 3)),
            Line(6, IGNORED, algorithms = TestDer.bytes(4, 1)),
            Line(7, "ISSUER", issuer = SctIssuer.Unreadable),
        )

    private fun one(
        vararg broken: Line,
        budget: Int = SctJudge.SIGNATURE_CHECKS,
    ): String {
        val sct =
            sct(
                broken.firstNotNullOfOrNull { it.log } ?: Log.B2,
                version = broken.maxOf { it.version },
                timestamp = broken.firstOrNull { it.timestamp != NOW }?.timestamp ?: NOW,
                leafIndex = broken.all { it.leafIndex },
                algorithms = broken.firstOrNull { it.number == 6 }?.algorithms ?: TestDer.bytes(4, 3),
            )
        return embedded(listOf(sct), broken.firstNotNullOfOrNull { it.issuer } ?: key, budget = budget).single()
    }

    @Test
    fun `each line decides alone, and of two the earlier one, with no signature checked`() {
        for (line in lines) {
            assertEquals(line.answer, one(line), "line ${line.number}")
            assertEquals(line.answer, one(line, budget = 0), "lines ${line.number} and 8")
        }
        assertEquals("BUDGET", embedded(listOf(sct(Log.B2)), budget = 0).single(), "line 8")
        for ((i, first) in lines.withIndex()) {
            for (second in lines.drop(i + 1).filter { it.number > first.number }) {
                // An SCT has one log and one issuer.
                val twoLogs = first.log != null && second.log != null
                val twoIssuers = first.issuer != null && second.issuer != null
                if (twoLogs || twoIssuers) continue
                assertEquals(first.answer, one(first, second), "lines ${first.number} and ${second.number}")
            }
        }
        assertEquals(0, verifier.calls.size)
    }

    @Test
    fun `an SCT from the TLS extension needs no issuer`() {
        assertEquals(listOf("A1"), tls(listOf(sct(Log.A1))))
        assertEquals(listOf(IGNORED), embedded(listOf(sct(Log.A1)), SctIssuer.None))
    }

    @Test
    fun `a log that is not tiled may send any extensions, and the time may be now`() {
        val sct = sct(Log.A1, leafIndex = true, timestamp = NOW)
        assertEquals(listOf("A1"), embedded(listOf(sct)))
    }

    @Test
    fun `an item seen before is ignored, and costs no check`() {
        val good = sct(Log.A1)
        val copies = List(40) { good }
        assertEquals(listOf("A1") + List(39) { IGNORED } + "B1", embedded(copies + sct(Log.B1)))
        // Two SCTs of one log that differ are two.
        assertEquals(listOf("A1", "A1"), embedded(listOf(good, sct(Log.A1, nonce = 1))))
    }

    @Test
    fun `an item seen before is ignored also when the first was not judged`() {
        fun twice(sct: ByteArray) = listOf(sct, sct)
        assertEquals(listOf("LOG_KEY", IGNORED), embedded(twice(sct(Log.ODD_KEY))))
        assertEquals(listOf("ISSUER", IGNORED), embedded(twice(sct(Log.A1)), SctIssuer.Unreadable))
        for (sig in listOf(Sig.UNSUPPORTED, Sig.THROWS)) {
            assertEquals(listOf("VERIFIER", IGNORED), embedded(twice(sct(Log.A1, sig))), "$sig")
        }
        assertEquals(listOf("BUDGET", IGNORED), embedded(twice(sct(Log.A1)), budget = 0))
        assertEquals(
            listOf("A1", "BUDGET", IGNORED, IGNORED),
            embedded(listOf(sct(Log.A1)) + twice(sct(Log.B1)) + sct(Log.A1), budget = 1),
        )
    }

    @Test
    fun `the 32nd check is made and the 33rd is not`() {
        val bad = List(31) { sct(Log.A1, Sig.INVALID, nonce = it) }
        val ignored = List(31) { IGNORED }
        val two = listOf(sct(Log.A1), sct(Log.B1))
        assertEquals(ignored + "A1" + "BUDGET", embedded(bad + two))
        assertEquals(32, verifier.calls.size)
        assertEquals(ignored + "A1" + "BUDGET", tls(bad + two))
        assertEquals(64, verifier.calls.size)
    }

    @Test
    fun `what costs no check leaves the budget, and is judged when it is spent`() {
        val free = List(40) { sct(Log.UNKNOWN, nonce = it) } + List(40) { sct(Log.ODD_KEY, nonce = it) }
        assertEquals("A1", embedded(free + sct(Log.A1)).last())
        val spent = List(32) { sct(Log.A1, Sig.INVALID, nonce = it) }
        val after = listOf(sct(Log.UNKNOWN), sct(Log.ODD_KEY), sct(Log.A2, algorithms = TestDer.bytes(2, 3)))
        assertEquals(listOf(IGNORED, "LOG_KEY", IGNORED), embedded(spent + after).takeLast(3))
    }

    @Test
    fun `a signature is checked once per SCT, delivery and issuer, and a known answer still costs`() {
        val shared = SctSignatures(verifier, leaf)
        val scts = List(32) { sct(Log.A1, nonce = it) } + sct(Log.B1)
        val first = embedded(scts, signatures = shared)
        assertEquals("BUDGET", first.last())
        assertEquals(32, verifier.calls.size)
        assertEquals(first, embedded(scts, signatures = shared))
        assertEquals(32, verifier.calls.size)
        embedded(scts, SctIssuer.Key("00".decodeHex().sha256()), shared)
        assertEquals(64, verifier.calls.size, "another issuer's key is another signature")
        tls(scts, shared)
        assertEquals(96, verifier.calls.size, "the TLS extension's is another signature")
        // A failure is remembered as one.
        val throwing = listOf(sct(Log.A1, Sig.THROWS))
        assertEquals(listOf("VERIFIER"), embedded(throwing, signatures = shared))
        assertEquals(listOf("VERIFIER"), embedded(throwing, signatures = shared))
        assertEquals(97, verifier.calls.size)
    }

    /** One evaluation of [scts] over [memo]; the answers, and how many signatures were checked. */
    private fun remembered(
        memo: SignatureMemo,
        scts: List<ByteArray>,
        signedLeaf: String = "leaf",
        issuer: SctIssuer.Key? = key,
        logs: CtLogList = list,
        budget: Int = SctJudge.SIGNATURE_CHECKS,
    ): Pair<List<String>, Int> {
        val before = verifier.calls.size
        val judge = SctJudge(logs, NOW, SctSignatures(verifier, leaf, memo), budget)
        val bytes = signedLeaf.encodeToByteArray()
        val answers =
            if (issuer == null) {
                judge.tls(items(scts)) { bytes }
            } else {
                judge.embedded(items(scts), issuer) { _, hash -> bytes + hash.toByteArray() }
            }
        val words = answers.map { if (it is SctAnswer.Good) "good" else text(it) }
        return words to verifier.calls.size - before
    }

    @Test
    fun `a later evaluation finds a verified signature, and any other question is asked anew`() {
        val memo: SignatureMemo = lruMap(100)
        val scts = listOf(sct(Log.A1))
        assertEquals(listOf("good") to 1, remembered(memo, scts))
        assertEquals(listOf("good") to 0, remembered(memo, scts))
        assertEquals(1, remembered(memo, scts, signedLeaf = "another leaf").second, "leaf")
        assertEquals(1, remembered(memo, scts, issuer = SctIssuer.Key("00".decodeHex().sha256())).second, "issuer")
        assertEquals(1, remembered(memo, scts, issuer = null).second, "delivery")
        assertEquals(1, remembered(memo, listOf(sct(Log.A1, nonce = 1))).second, "signature")
        val rekeyed = CtLogList(mapOf(Log.A1.id to CtLog(Log.B1.spki, "Operator A", tiled = false, p256 = true)))
        assertEquals(1, remembered(memo, scts, logs = rekeyed).second, "log key")
        assertEquals(6, memo.size)
        assertEquals(listOf("good") to 0, remembered(memo, scts))
    }

    @Test
    fun `an SCT is never answered by a certificate the walk verified, nor a certificate by an SCT`() {
        // The walk's key is the SHA-256 of a certificate, here of the very bytes the log signed.
        val message = "leaf".encodeToByteArray() + key.spkiHash.toByteArray()
        val walks = message.toByteString().sha256() to Log.A1.spki.sha256()
        val memo: SignatureMemo = lruMap(100)
        memo.put(walks, VerifyResult.VERIFIED)
        assertEquals(listOf(IGNORED) to 1, remembered(memo, listOf(sct(Log.A1, Sig.INVALID))))
        val fresh: SignatureMemo = lruMap(100)
        assertEquals(listOf("good") to 1, remembered(fresh, listOf(sct(Log.A1))))
        assertNull(fresh[walks])
    }

    @Test
    fun `only a verified signature is kept for later`() {
        val memo: SignatureMemo = lruMap(100)
        for (sig in listOf(Sig.INVALID, Sig.UNSUPPORTED, Sig.THROWS)) {
            val first = remembered(memo, listOf(sct(Log.A1, sig)))
            assertEquals(1, first.second)
            assertEquals(first, remembered(memo, listOf(sct(Log.A1, sig))), "$sig")
            assertEquals(0, memo.size, "$sig")
        }
    }

    @Test
    fun `a signature found costs budget as a check does`() {
        val memo: SignatureMemo = lruMap(100)
        val two = listOf(sct(Log.A1), sct(Log.B1))
        assertEquals(listOf("good", "good") to 2, remembered(memo, two))
        assertEquals(listOf("good", "BUDGET") to 0, remembered(memo, two, budget = 1))
    }

    @Test
    fun `the reasons are the design's four`() {
        assertEquals(listOf("LOG_KEY", "ISSUER", "BUDGET", "VERIFIER"), CtUnjudged.entries.map { it.name })
    }

    private companion object {
        const val IGNORED = "-"
    }
}
