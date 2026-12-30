// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.ChainSource
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.PathBuilderFallback
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktCounters
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.UnevaluatedReason
import dev.revokt.VerifyResult
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import java.net.Socket
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * `revokt.counters()` (spec §4 `RevoktCounters`, §5.1 flow step 3a and "Lifecycle", §8 "What `OBSERVE` yields"): the
 * `RevoktCountersTest` row of `test-plan.md` and the `Rule` model's [0.3] counter items, through the trust manager's
 * direct calls. The counting rules over built verdicts are `LiveCountersTest`'s (revokt-engine).
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktCountersTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun closeAll() {
        opened.forEach { it.close() }
    }

    /** The platform trust under test: [delegate], whose anchors are the test CA. */
    private class TestTrust(
        val delegate: X509TrustManager = TestPki.recordingTrustManager(),
    ) : PlatformTrust {
        private val fallback = PkixPathBuilderFallback()

        override fun defaultDelegate(): X509TrustManager = delegate

        override fun requiresExtendedDelegate(): Boolean = true

        override fun verifiedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate>? = null

        override fun cleanedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate> = chain.toList()

        override fun isSameTrustConfiguration(
            delegate: X509TrustManager,
            hostname1: String?,
            hostname2: String?,
        ): Boolean = true

        override fun pathBuilder(): PathBuilderFallback = fallback

        override fun anchors(delegate: X509TrustManager): List<X509Certificate> = listOf(TestPki.ca)
    }

    /** A platform that accepts every chain, so revokt sees what no real platform would hand it. */
    private class AcceptAll : X509ExtendedTrustManager() {
        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = Unit

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = Unit

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = Unit

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = Unit

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = Unit

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = Unit

        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf(TestPki.ca)
    }

    /** No required dataset, so no `NO_DATA` (no revokt-jsse test installs data) and an `ENFORCE` start validates. */
    private val accepting: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    /** `STRICT` without data: it rejects `NO_ISSUER` and `PARSE_FAILED`. */
    private val rejecting: RevoktPolicy =
        RevoktPolicy.STRICT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    /** A verifier that verifies no signature, so the walker finds no path: `NO_ISSUER(PLATFORM_ONLY)`. */
    private val refusingVerifier =
        object : SignatureVerifier {
            override fun verify(
                sigAlg: ByteArray,
                spki: ByteArray,
                message: ByteArray,
                signature: ByteArray,
            ): VerifyResult = VerifyResult.INVALID

            override fun unsupportedOids(): Set<String> = emptySet()
        }

    private val chain: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate, TestPki.ca)

    private fun builder(
        enforcement: Enforcement = Enforcement.ENFORCE,
        policy: RevoktPolicy = accepting,
        trust: PlatformTrust = TestTrust(),
    ): Revokt.Builder =
        bare().enforcement(enforcement).policy(policy).also {
            it.platformTrust = trust
            it.revocationEngine(StubEngine())
        }

    /** [builder] with the refusing verifier and no fallback, under [rejecting]. */
    private fun refusing(enforcement: Enforcement): Revokt.Builder =
        builder(enforcement, rejecting).signatureVerifier(refusingVerifier).pkixFallback(false)

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    private fun Revokt.check(certificates: Array<X509Certificate> = chain) =
        trustManager.checkServerTrusted(certificates, "UNKNOWN")

    /** The counters `close()` freezes: all but `unevaluated` (and the `trustManagerCount` gauge). */
    private fun RevoktCounters.frozenPart(): List<Any> =
        listOf(
            evaluations,
            rejects,
            wouldRejects,
            shadowWouldRejects,
            fired,
            exempted,
            noData,
            stale,
            noIssuer,
            parseFailed,
            chainSources,
            fallbackUsed,
            verifierErrors,
            candidatesDropped,
            storeFailures,
            droppedEvents,
            droppedRejectedEvents,
            listenerFailures,
            dataWaits,
            dataWaitTimeouts,
            evaluationsWhilePending,
        )

    @Test
    fun `a live status is zero-filled over every key set`() {
        val revokt = builder().open()
        revokt.start()
        revokt.check()
        val s = revokt.counters()
        assertEquals(1, s.evaluations)
        for (map in listOf(s.rejects, s.wouldRejects, s.shadowWouldRejects, s.fired, s.exempted)) {
            assertEquals(Rule.entries, map.keys.toList())
        }
        for (map in listOf(
            s.noData,
            s.stale,
            s.evaluationsWhilePending,
        )) {
            assertEquals(Dataset.entries, map.keys.toList())
        }
        assertEquals(PathReason.entries.filter { it.status == PathStatus.NO_ISSUER }, s.noIssuer.keys.toList())
        assertEquals(PathReason.entries.filter { it.status == PathStatus.PARSE_FAILED }, s.parseFailed.keys.toList())
        assertEquals(ChainSource.entries, s.chainSources.keys.toList())
        assertEquals(UnevaluatedReason.entries, s.unevaluated.keys.toList())
        assertEquals(1, s.chainSources.getValue(ChainSource.RECONSTRUCTED), "the walker rebuilt the honest chain")
        assertEquals(0, s.fired.values.sum(), "an honest chain fires nothing")
    }

    @Test
    fun `rejects advance under ENFORCE only and wouldRejects under OBSERVE only, PLATFORM_ONLY on noIssuer`() {
        val enforced = refusing(Enforcement.ENFORCE).open()
        enforced.start()
        var thrown = 0
        repeat(2) {
            assertFailsWith<RevoktCertificateException> { enforced.check() }
            thrown++
        }
        val e = enforced.counters()
        assertEquals(2, e.evaluations)
        assertEquals(mapOf(Rule.NO_ISSUER to 2L), e.rejects.filterValues { it > 0 })
        assertEquals(thrown.toLong(), e.rejects.values.sum(), "rejects sum to the rejections")
        assertTrue(e.wouldRejects.values.all { it == 0L }, "no wouldRejects under ENFORCE")
        assertEquals(2, e.noIssuer.getValue(PathReason.PLATFORM_ONLY))
        assertEquals(e.fired.getValue(Rule.NO_ISSUER), e.noIssuer.values.sum())

        val observed = refusing(Enforcement.OBSERVE).open()
        observed.start()
        observed.check()
        val o = observed.counters()
        assertEquals(1, o.evaluations)
        assertEquals(mapOf(Rule.NO_ISSUER to 1L), o.wouldRejects.filterValues { it > 0 })
        assertTrue(o.rejects.values.all { it == 0L }, "no rejects under OBSERVE")
        assertEquals(1, o.noIssuer.getValue(PathReason.PLATFORM_ONLY))
    }

    @Test
    fun `unevaluated counts NOT_STARTED, CLOSED and OFF, each with evaluations unchanged`() {
        val revokt = refusing(Enforcement.ENFORCE).open()
        revokt.check()
        val created = revokt.counters()
        assertEquals(1, created.unevaluated.getValue(UnevaluatedReason.NOT_STARTED))
        assertEquals(0, created.evaluations)
        revokt.start()
        assertFailsWith<RevoktCertificateException> { revokt.check() }
        assertEquals(1, revokt.counters().evaluations)
        revokt.close()
        revokt.check()
        revokt.check()
        val closed = revokt.counters()
        assertEquals(2, closed.unevaluated.getValue(UnevaluatedReason.CLOSED))
        assertEquals(1, closed.unevaluated.getValue(UnevaluatedReason.NOT_STARTED))
        assertEquals(1, closed.evaluations)

        val off = refusing(Enforcement.OFF).open()
        off.start()
        off.check()
        assertEquals(1, off.counters().unevaluated.getValue(UnevaluatedReason.OFF))
        assertEquals(0, off.counters().evaluations)
    }

    @Test
    fun `evaluations are frozen after close, and only unevaluated advances`() {
        val revokt = refusing(Enforcement.OBSERVE).open()
        revokt.start()
        revokt.check()
        revokt.check()
        revokt.close()
        val atClose = revokt.counters()
        assertEquals(2, atClose.evaluations)
        assertEquals(2, atClose.wouldRejects.getValue(Rule.NO_ISSUER))
        revokt.check()
        revokt.close()
        val later = revokt.counters()
        assertEquals(atClose.frozenPart(), later.frozenPart())
        assertEquals(1, later.unevaluated.getValue(UnevaluatedReason.CLOSED))
    }

    @Test
    fun `a handshake still in flight when close returns is not counted after it`() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        // The walk's first signature check holds the handshake past its lifecycle read. Bounded, so a close() that
        // drains in-flight handshakes still returns: the handshake then ends before the freeze.
        val holding =
            object : SignatureVerifier {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult {
                    entered.countDown()
                    release.await(5, TimeUnit.SECONDS)
                    return VerifyResult.INVALID
                }

                override fun unsupportedOids(): Set<String> = emptySet()
            }
        val revokt =
            builder(Enforcement.OBSERVE, rejecting).signatureVerifier(holding).pkixFallback(false).open()
        revokt.start()
        val manager = revokt.trustManager
        val handshake = thread(name = "revokt-status-in-flight") { manager.checkServerTrusted(chain, "UNKNOWN") }
        assertTrue(entered.await(10, TimeUnit.SECONDS), "the handshake reached the walk")
        revokt.close()
        val atClose = revokt.counters()
        release.countDown()
        handshake.join(10_000)
        assertFalse(handshake.isAlive)
        assertEquals(atClose.frozenPart(), revokt.counters().frozenPart(), "frozen once close() returned")
    }

    @Test
    fun `parseFailed sums to fired PARSE_FAILED, and a dropped issuer counts candidatesDropped`() {
        val revokt = builder(trust = TestTrust(AcceptAll())).open()
        revokt.start()
        // A null certificate has no bytes: as the leaf PARSE_FAILED(STRUCTURE), as an issuer a dropped candidate.
        @Suppress("UNCHECKED_CAST")
        val nullLeaf = arrayOfNulls<X509Certificate>(1) as Array<X509Certificate>
        revokt.check(nullLeaf)
        revokt.check(nullLeaf)

        @Suppress("UNCHECKED_CAST")
        val nullIssuer = arrayOf(TestPki.loopback.certificate, null, TestPki.ca) as Array<X509Certificate>
        revokt.check(nullIssuer)
        val s = revokt.counters()
        assertEquals(3, s.evaluations)
        assertEquals(2, s.fired.getValue(Rule.PARSE_FAILED))
        assertEquals(2, s.parseFailed.getValue(PathReason.STRUCTURE))
        assertEquals(s.fired.getValue(Rule.PARSE_FAILED), s.parseFailed.values.sum())
        assertEquals(1, s.candidatesDropped, "the null issuer")
        assertTrue(s.rejects.values.all { it == 0L }, "DEFAULT allows PARSE_FAILED")
    }

    @Test
    fun `Evaluator evaluate advances no counter and emits nothing, while Revokt evaluate counts and emits`() {
        val revokt = refusing(Enforcement.ENFORCE).open()
        revokt.start()
        val events = LinkedBlockingQueue<RevoktEvent>()
        revokt.addListener(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    events += event
                }
            },
        ) { it.run() }
        val before = revokt.counters()
        revokt.evaluator.evaluate(
            EvaluationRequest
                .Builder()
                .presented(chain.map { it.encoded })
                .build(),
        )
        assertEquals(before, revokt.counters())
        assertTrue(events.isEmpty())
        // Revokt.evaluate counts and emits as a handshake does (spec §4), and returns the reject.
        revokt.evaluate(chain.toList())
        val after = revokt.counters()
        assertEquals(before.evaluations + 1, after.evaluations)
        assertEquals(1, after.rejects.getValue(Rule.NO_ISSUER))
        assertEquals(1, events.size)
    }

    @Test
    fun `trustManagerCount counts the default trust manager once it exists`() {
        val revokt = builder().open()
        assertEquals(0, revokt.counters().trustManagerCount)
        revokt.trustManager
        assertEquals(1, revokt.counters().trustManagerCount)
        revokt.start()
        revokt.trustManager
        assertEquals(1, revokt.counters().trustManagerCount)
    }
}
