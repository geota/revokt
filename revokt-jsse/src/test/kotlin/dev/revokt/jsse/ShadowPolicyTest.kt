// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.EngineErrorProducer
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.LogLevel
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktListener
import dev.revokt.RevoktLogger
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Severity
import dev.revokt.UnevaluatedReason
import dev.revokt.Verdict
import dev.revokt.jsse.fetch.TestPki
import kotlinx.coroutines.Dispatchers
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * `revokt.shadowPolicy` (spec §4 `shadowPolicy`, `RevoktCounters.shadowWouldRejects`, `RevoktEvent.shadowVerdict`, §5.1
 * flow steps 2 and 3a, §8 "What `shadowPolicy` yields"): the `ShadowPolicyTest` row of `test-plan.md`, through the
 * trust manager's direct calls. The re-run itself is `ShadowEvaluateTest` and the handshake wiring
 * `ShadowHandshakeTest` (revokt-engine).
 *
 * No revokt-jsse test installs data, so a shadow requiring `CRLITE` fires `NO_DATA` while the enforced policy, which
 * requires nothing, accepts.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ShadowPolicyTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun closeAll() {
        opened.forEach { it.close() }
    }

    /** The platform trust under test: the recording delegate, whose anchors are the test CA. */
    private class TestTrust : PlatformTrust {
        private val delegate: X509TrustManager = TestPki.recordingTrustManager()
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

    /** No required dataset, so no `NO_DATA`, and an `ENFORCE` start validates. */
    private val accepting: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    private val chain: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate, TestPki.ca)

    /** Every line logged, with its level. */
    private val logged: MutableList<Pair<LogLevel, String>> = Collections.synchronizedList(ArrayList())

    /** Every event, delivered on the handshake thread. */
    private val events: MutableList<RevoktEvent> = Collections.synchronizedList(ArrayList())

    /** Calls of [throwingExemption]. */
    private var exemptionCalls = 0

    private val throwingExemption =
        Exemption {
            exemptionCalls++
            error("consumer exemption")
        }

    /** `STRICT`, whose `NO_DATA` exemption throws. */
    private val throwingShadow: RevoktPolicy =
        RevoktPolicy.STRICT
            .newBuilder()
            .exempt(Rule.NO_DATA, throwingExemption)
            .build()

    private fun builder(enforcement: Enforcement = Enforcement.ENFORCE): Revokt.Builder =
        bare().enforcement(enforcement).policy(accepting).also {
            it.platformTrust = TestTrust()
            it.revocationEngine(StubEngine())
            it.logger = RevoktLogger { level, message, _ -> logged += level to message }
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

    private fun Revokt.check() = trustManager.checkServerTrusted(chain, "UNKNOWN")

    private fun shadowWarnings(): List<String> =
        synchronized(logged) { logged.filter { it.first == LogLevel.WARN && it.second.startsWith("shadowPolicy: ") } }
            .map { it.second }

    @Test
    fun `ShadowPolicyTest a throwing shadow exemption is not exempt plus a shadow-only EngineError`() {
        for (enforcement in listOf(Enforcement.ENFORCE, Enforcement.OBSERVE)) {
            events.clear()
            val revokt = builder(enforcement).shadowPolicy(throwingShadow).open()
            revokt.start()
            revokt.check()
            val event = events.single()
            val enforced = assertIs<Verdict.Accepted>(event.verdict, "$enforcement: the enforced verdict is unchanged")
            assertTrue(enforced.findings.none { it is Finding.EngineError }, "$enforcement")
            assertEquals(emptySet(), enforced.firedRules)
            val shadow = assertIs<Verdict.Rejected>(event.shadowVerdict, "$enforcement")
            assertTrue(Rule.NO_DATA in shadow.firedRules && Rule.ENGINE_ERROR in shadow.firedRules, "$shadow")
            assertTrue(shadow.findings.none { it is Finding.Exempted }, "not exempt")
            assertEquals(
                listOf(EngineErrorProducer.EXEMPTION),
                shadow.findings.filterIsInstance<Finding.EngineError>().map { it.producer },
            )
            val s = revokt.counters()
            assertEquals(1, s.shadowWouldRejects.getValue(shadow.rejectingRule), "$enforcement")
            assertEquals(1, s.shadowWouldRejects.values.sum())
            assertEquals(0, s.rejects.values.sum() + s.wouldRejects.values.sum())
            assertEquals(0, s.fired.values.sum() + s.exempted.values.sum(), "the shadow touches no other counter")
        }
        assertEquals(2, exemptionCalls)
    }

    @Test
    fun `ShadowPolicyTest under OFF no shadow runs`() {
        val revokt = builder(Enforcement.OFF).shadowPolicy(throwingShadow).open()
        revokt.start()
        revokt.check()
        assertEquals(0, exemptionCalls)
        assertTrue(events.isEmpty())
        val s = revokt.counters()
        assertEquals(0, s.shadowWouldRejects.values.sum())
        assertEquals(1, s.unevaluated.getValue(UnevaluatedReason.OFF))
    }

    @Test
    fun `ShadowPolicyTest a shadow whose validate(ENFORCE) has an ERROR is accepted, with a WARN line`() {
        // STRICT requires CRLITE and rejects NO_DATA, with no seed: an ERROR under ENFORCE as the enforced policy.
        val asPolicy = bare().policy(RevoktPolicy.STRICT).build()
        opened += asPolicy
        val error = asPolicy.validate(Enforcement.ENFORCE).filter { it.severity == Severity.ERROR }
        assertEquals(listOf(DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA), error.map { it.code })
        // Through the builder: logged once at build().
        val built = builder().shadowPolicy(RevoktPolicy.STRICT).open()
        val atBuild = shadowWarnings()
        assertTrue(
            atBuild.any {
                it.startsWith(
                    "shadowPolicy: ${Severity.WARNING} ${DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA}: ",
                )
            },
            "$atBuild",
        )
        assertTrue(atBuild.any { " ${DiagnosticCode.CT_REJECTS_WITHOUT_LIST}: " in it }, "$atBuild")
        built.start()
        assertSame(RevoktPolicy.STRICT, built.shadowPolicy)
        // Through the setter, in STARTED: accepted, logged at WARN, never on the state's diagnostics.
        logged.clear()
        val revokt = builder().open()
        revokt.start()
        revokt.shadowPolicy = RevoktPolicy.STRICT
        assertSame(RevoktPolicy.STRICT, revokt.shadowPolicy)
        assertEquals(atBuild, shadowWarnings(), "the setter logs what build() does")
        assertTrue(atBuild.all { it.startsWith("shadowPolicy: ${Severity.WARNING} ") }, "validated under OBSERVE")
        for (r in listOf(built, revokt)) {
            val codes =
                r.state.value.diagnostics
                    .map { it.code }
            assertTrue(DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA !in codes, "$codes")
        }
        // It takes effect at the next handshake.
        revokt.check()
        assertEquals(Rule.NO_DATA, events.last().shadowVerdict?.rejectingRule)
        assertEquals(1, revokt.counters().shadowWouldRejects.getValue(Rule.NO_DATA))
    }

    @Test
    fun `ShadowPolicyTest the setter works in every lifecycle state`() {
        val revokt = builder().open()
        assertNull(revokt.shadowPolicy)
        revokt.shadowPolicy = null
        revokt.start()
        revokt.shadowPolicy = throwingShadow
        assertSame(throwingShadow, revokt.shadowPolicy)
        revokt.shadowPolicy = throwingShadow
        assertSame(throwingShadow, revokt.shadowPolicy)
        revokt.shadowPolicy = null
        assertNull(revokt.shadowPolicy)
        revokt.check()
        assertNull(events.single().shadowVerdict, "a null shadow runs nothing")
        assertEquals(0, exemptionCalls)
        revokt.close()
        revokt.shadowPolicy = RevoktPolicy.STRICT
        assertSame(RevoktPolicy.STRICT, revokt.shadowPolicy)
        assertTrue(shadowWarnings().isNotEmpty())
    }

    @Test
    fun `the setter logs without its lock, so a start elsewhere ends while the logger runs`() {
        val self = AtomicReference<Revokt>()
        val ended = AtomicReference<Boolean>()
        val builder = builder()
        builder.logger =
            RevoktLogger { _, message, _ ->
                val revokt = self.get()
                if (revokt != null && message.startsWith("shadowPolicy: ") && ended.get() == null) {
                    val starter = thread(isDaemon = true) { revokt.start() }
                    starter.join(START_WAIT_MILLIS)
                    ended.set(!starter.isAlive)
                }
            }
        val revokt = builder.open()
        self.set(revokt)
        revokt.shadowPolicy = RevoktPolicy.STRICT
        assertEquals(true, ended.get(), "start() waited for the logger")
    }

    @Suppress("InjectDispatcher") // Injected into the builder: the configuration under test.
    @Test
    fun `a shadow's diagnostics are its own - configuration-only codes are not logged for it`() {
        val unconfined = builder().also { it.ioDispatcher = Dispatchers.Unconfined }
        val revokt = unconfined.shadowPolicy(RevoktPolicy.STRICT).open()
        val own = revokt.validate(Enforcement.OBSERVE).map { it.code }
        assertTrue(DiagnosticCode.IO_DISPATCHER_UNCONFINED in own, "$own")
        revokt.shadowPolicy = RevoktPolicy.STRICT
        val lines = shadowWarnings()
        assertTrue(lines.isNotEmpty())
        assertTrue(lines.none { DiagnosticCode.IO_DISPATCHER_UNCONFINED.name in it }, "$lines")
        assertTrue(lines.any { DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA.name in it }, "$lines")
    }

    private companion object {
        /** Long enough for a start without data on a loaded host. */
        const val START_WAIT_MILLIS = 10_000L
    }
}
