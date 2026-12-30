// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.Outcome
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotSame

/** Every eligible trust manager and Revokt.evaluate call evaluates, counts and emits (spec §5.1). */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class FreshEvaluationWiringTest {
    private val opened = ArrayList<Revokt>()
    private val holds = ArrayList<CountDownLatch>()

    @AfterTest
    fun closeAll() {
        holds.forEach { it.countDown() }
        opened.forEach { it.close() }
    }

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

    /** `STRICT` without data: it rejects `NO_ISSUER`. */
    private val rejecting: RevoktPolicy =
        RevoktPolicy.STRICT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    private val chain: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate, TestPki.ca)

    private val events: MutableList<RevoktEvent> = Collections.synchronizedList(ArrayList())

    private fun builder(
        enforcement: Enforcement = Enforcement.OBSERVE,
        policy: RevoktPolicy = rejecting,
        trust: TestTrust = TestTrust(),
        fallback: Boolean = false,
    ): Revokt.Builder =
        bare()
            .enforcement(enforcement)
            .policy(policy)
            .signatureVerifier(refusingVerifier)
            .pkixFallback(fallback)
            .also {
                it.platformTrust = trust
                it.revocationEngine(StubEngine())
            }

    private fun Revokt.Builder.open(): Revokt =
        build().also {
            opened += it
            it.addListener(
                object : RevoktListener {
                    override fun onVerdict(event: RevoktEvent) {
                        events += event
                    }
                },
            ) { task -> task.run() }
        }

    @Test
    fun `ENFORCE with a rejected chain twice - two exceptions, two rejects, two events`() {
        val revokt = builder(Enforcement.ENFORCE).open()
        revokt.start()
        val thrown =
            List(2) {
                assertFailsWith<RevoktCertificateException> {
                    revokt.trustManager.checkServerTrusted(chain, "UNKNOWN")
                }
            }
        assertNotSame(thrown[0].verdict, thrown[1].verdict)
        val counters = revokt.counters()
        assertEquals(2, counters.rejects.getValue(Rule.NO_ISSUER))
        assertEquals(2, events.size)
    }

    @Test
    fun `Revokt evaluate and each delegate evaluate freshly`() {
        val revokt = builder().open()
        revokt.start()
        revokt.trustManager.checkServerTrusted(chain, "UNKNOWN")
        val evaluated = revokt.evaluate(chain.toList())
        assertIs<Verdict.Rejected>(evaluated)
        val other = TestPki.recordingTrustManager()
        revokt.evaluate(chain.toList(), delegate = other)
        assertEquals(3, revokt.counters().evaluations)
        assertEquals(3, events.size)
    }

    @Test
    fun `a verdict allowed while CRLITE was pending is not served once the start task ends with no generation`() {
        val held = CountDownLatch(1).also { holds += it }
        val seed =
            ScriptedSeed({ headerSeed() }) {
                if (Thread.currentThread().name.startsWith("revokt-loader")) held.await(30, TimeUnit.SECONDS)
            }
        // NO_DATA rejects under OBSERVE, so the seed loads on the loader and the verdict is a would-reject; the PKIX
        // fallback finds the path the refusing verifier cannot.
        val requiring =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.NO_DATA, Outcome.REJECT)
                .build()
        val revokt = builder(policy = requiring, fallback = true).seed(seed.source).open()
        val starter = thread(name = "evaluation-start") { revokt.start() }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (revokt.lifecycleNow != RevoktLifecycle.STARTED) {
            check(System.nanoTime() < deadline) { "start() did not flip" }
            Thread.onSpinWait()
        }
        // The SSLEngine overload never waits: the dataset is pending, so the verdict is a pending allow.
        revokt.trustManager.checkServerTrusted(chain, "UNKNOWN", null as SSLEngine?)
        assertEquals(1, revokt.counters().evaluationsWhilePending.getValue(Dataset.CRLITE))
        assertEquals(0, revokt.counters().wouldRejects.getValue(Rule.NO_DATA))
        held.countDown()
        starter.join(30_000)
        // The unreadable seed installs nothing: pending clears with generationEpoch advanced.
        revokt.trustManager.checkServerTrusted(chain, "UNKNOWN", null as SSLEngine?)
        assertEquals(1, revokt.counters().wouldRejects.getValue(Rule.NO_DATA))
    }
}
