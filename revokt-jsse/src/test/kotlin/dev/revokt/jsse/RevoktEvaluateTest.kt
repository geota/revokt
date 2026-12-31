// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.EvaluationOrigin
import dev.revokt.Outcome
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.UnevaluatedReason
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import java.lang.ref.Reference
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * `Revokt.evaluate(chain, host, delegate)` (spec §4; §5.1 flow steps 1 to 3b): step 1 always runs as the delegate's
 * 2-arg call with authType `UNKNOWN`, and a reject there propagates unchanged with no verdict; then the registry
 * instance for the delegate evaluates as a handshake does (counted, emitted, shadowed), never waiting, and the verdict
 * is returned, never thrown. That `Evaluator.evaluate` counts and emits nothing beside it is `RevoktCountersTest`'s row.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktEvaluateTest {
    private val opened = ArrayList<Revokt>()
    private val holds = ArrayList<CountDownLatch>()

    @AfterTest
    fun closeAll() {
        holds.forEach { it.countDown() }
        opened.forEach { it.close() }
    }

    private val chain: List<X509Certificate> = listOf(TestPki.loopback.certificate, TestPki.ca)

    /** No required dataset, so no `NO_DATA` (no revokt-jsse test installs data) and an `ENFORCE` start validates. */
    private val accepting: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    /** `STRICT` without data: it rejects `NO_ISSUER`. */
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

    private fun builder(
        enforcement: Enforcement = Enforcement.ENFORCE,
        policy: RevoktPolicy = accepting,
    ): Revokt.Builder =
        bare().enforcement(enforcement).policy(policy).revocationEngine(StubEngine()).also {
            it.platformTrust = PerDelegateTrust()
        }

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    /** A started instance that rejects [chain] (`NO_ISSUER` under `STRICT`), under [enforcement]. */
    private fun rejectingRevokt(enforcement: Enforcement = Enforcement.ENFORCE): Revokt =
        builder(enforcement, rejecting)
            .signatureVerifier(refusingVerifier)
            .pkixFallback(false)
            .open()
            .also { it.start() }

    @Test
    fun `a step-1 reject propagates the delegate's exception unchanged, with no verdict counted or emitted`() {
        val revokt = rejectingRevokt()
        val events = LinkedBlockingQueue<RevoktEvent>()
        revokt.addListener(collecting(events)) { it.run() }
        val delegate = ScriptedDelegate()
        val reject = CertificateException("the platform refused it")
        delegate.rejects = reject
        val before = revokt.counters()
        val thrown = assertFailsWith<CertificateException> { revokt.evaluate(chain, "example.com", delegate) }
        assertSame(reject, thrown)
        assertEquals(listOf<String?>("UNKNOWN"), delegate.authTypes, "the 2-arg call, authType UNKNOWN")
        assertEquals(before.evaluations, revokt.counters().evaluations)
        assertEquals(before.unevaluated, revokt.counters().unevaluated)
        assertTrue(events.isEmpty())
    }

    @Test
    fun `a verdict is returned, never thrown, counted, emitted with host prime and shadowed as a handshake's`() {
        val revokt = rejectingRevokt()
        revokt.shadowPolicy = rejecting
        val events = LinkedBlockingQueue<RevoktEvent>()
        revokt.addListener(collecting(events)) { it.run() }
        val delegate = ScriptedDelegate()
        // Held, as a caller that evaluates with a delegate does: the registry holds its instances weakly.
        val manager = revokt.trustManager(delegate)
        val verdict = revokt.evaluate(chain, "Example.COM.", delegate)
        assertIs<Verdict.Rejected>(verdict, "under ENFORCE the reject is returned, not thrown")
        assertEquals(Rule.NO_ISSUER, verdict.rejectingRule)
        assertEquals(listOf<String?>("UNKNOWN"), delegate.authTypes)
        val counters = revokt.counters()
        assertEquals(1, counters.evaluations)
        assertEquals(1, counters.rejects.getValue(Rule.NO_ISSUER))
        assertEquals(1, counters.shadowWouldRejects.getValue(Rule.NO_ISSUER))
        val event = assertNotNull(events.poll(10, TimeUnit.SECONDS))
        assertSame(verdict, event.verdict)
        assertEquals("example.com", event.host)
        assertIs<Verdict.Rejected>(event.shadowVerdict)
        // The registry instance for the delegate did it: no second instance.
        assertSame(manager, revokt.trustManager(delegate))
        assertEquals(1, revokt.counters().trustManagerCount)
        Reference.reachabilityFence(manager)
    }

    @Test
    fun `an event says whether a trust manager or a call of evaluate asked, and evaluate checks no host`() {
        val revokt = rejectingRevokt()
        val events = LinkedBlockingQueue<RevoktEvent>()
        revokt.addListener(collecting(events)) { it.run() }
        assertFailsWith<RevoktCertificateException> {
            revokt.trustManager.checkServerTrusted(chain.toTypedArray(), "UNKNOWN")
        }
        assertIs<Verdict.Rejected>(revokt.evaluate(chain))
        val origins = List(2) { assertNotNull(events.poll(10, TimeUnit.SECONDS)).origin }
        assertEquals(listOf(EvaluationOrigin.TRUST_MANAGER, EvaluationOrigin.DIRECT), origins)
        assertEquals(2, revokt.counters().rejects.getValue(Rule.NO_ISSUER), "the counters take both")

        val other = builder().open().also { it.start() }
        assertIs<Verdict.Accepted>(other.evaluate(chain, "not-in-the-certificate.example"))
    }

    @Test
    fun `under OBSERVE the verdict counts wouldRejects, and a null delegate is revokt trustManager's`() {
        val revokt = rejectingRevokt(Enforcement.OBSERVE)
        assertIs<Verdict.Rejected>(revokt.evaluate(chain))
        assertEquals(1, revokt.counters().wouldRejects.getValue(Rule.NO_ISSUER))
        assertEquals(0, revokt.counters().rejects.getValue(Rule.NO_ISSUER))
        assertEquals(1, revokt.counters().trustManagerCount, "the default delegate's instance, created")
        assertSame(revokt.trustManager, revokt.trustManager(revokt.config.defaultDelegate))
    }

    @Test
    fun `with a delegate it creates the registry instance, counting toward the cap`() {
        val revokt = builder().maxTrustManagers(1).open()
        revokt.start()
        val first = ScriptedDelegate()
        // Held, as a caller that evaluates repeatedly with a delegate does (spec §4).
        val manager = revokt.trustManager(first)
        assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, first))
        assertEquals(1, revokt.counters().trustManagerCount)
        val capped = ScriptedDelegate()
        val e = assertFailsWith<IllegalStateException> { revokt.evaluate(chain, null, capped) }
        assertEquals("1 live trust managers; close clients or reuse delegates", e.message)
        assertTrue(capped.authTypes.isEmpty(), "resolving the instance, and its throw, precede step 1")
        assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, first), "the same delegate: the same instance")
        assertEquals(2, revokt.counters().evaluations)
        assertSame(manager, revokt.trustManager(first))
        Reference.reachabilityFence(manager)
    }

    @Test
    fun `outside STARTED and under OFF step 1 runs, unevaluated counts its reason, and there is no verdict`() {
        val created = builder().open()
        val delegate = ScriptedDelegate()
        assertFailsWith<IllegalStateException> { created.evaluate(chain, null, delegate) }
        assertEquals(listOf<String?>("UNKNOWN"), delegate.authTypes)
        assertEquals(1, created.counters().unevaluated.getValue(UnevaluatedReason.NOT_STARTED))
        val off = builder(Enforcement.OFF).open()
        off.start()
        assertFailsWith<IllegalStateException> { off.evaluate(chain) }
        assertEquals(1, off.counters().unevaluated.getValue(UnevaluatedReason.OFF))
        created.start()
        created.close()
        assertFailsWith<IllegalStateException> { created.evaluate(chain, null, delegate) }
        assertEquals(1, created.counters().unevaluated.getValue(UnevaluatedReason.CLOSED))
        assertEquals(0, created.counters().evaluations)
        // A step-1 reject still propagates first, unchanged.
        val reject = CertificateException("refused")
        delegate.rejects = reject
        assertSame(reject, assertFailsWith<CertificateException> { created.evaluate(chain, null, delegate) })
    }

    @Test
    fun `it never waits for data, where a waiting handshake would`() {
        // needsData through NO_ISSUER, NO_DATA allowed (so not the sole-seed configuration), and the seed's load held on
        // the loader: the dataset stays pending.
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.NO_DATA, Outcome.ALLOW)
                .rule(Rule.NO_ISSUER, Outcome.REJECT)
                .build()
        val held = CountDownLatch(1).also { holds += it }
        val seed =
            ScriptedSeed({ headerSeed() }) {
                if (Thread.currentThread().name.startsWith("revokt-loader")) held.await(30, TimeUnit.SECONDS)
            }
        val revokt =
            builder(Enforcement.OBSERVE, policy)
                .seed(seed.source)
                .initialDataWaitMillis(30_000)
                .open()
        val starter = thread(name = "evaluate-start") { revokt.start() }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (revokt.lifecycleNow != RevoktLifecycle.STARTED) {
            check(System.nanoTime() < deadline) { "start() did not flip" }
            Thread.onSpinWait()
        }
        assertNotNull(revokt.evaluate(chain))
        assertEquals(0, revokt.counters().dataWaits, "no step 0")
        assertEquals(1, revokt.counters().evaluations)
        held.countDown()
        starter.join(30_000)
    }

    /** A listener that collects every event into [events]. */
    private fun collecting(events: LinkedBlockingQueue<RevoktEvent>): RevoktListener =
        object : RevoktListener {
            override fun onVerdict(event: RevoktEvent) {
                events += event
            }

            override fun onStateChanged(state: RevoktState) = Unit
        }
}
