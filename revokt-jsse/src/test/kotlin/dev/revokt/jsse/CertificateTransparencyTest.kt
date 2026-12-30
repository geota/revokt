// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CtStatus
import dev.revokt.EvaluationRequest
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.Finding
import dev.revokt.HttpFetcher
import dev.revokt.Outcome
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SystemAnchors
import dev.revokt.Verdict
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import java.security.cert.CertificateException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Spec §5.7 through a running [Revokt] and Mozilla's recorded source: [TestPki]'s CA is a private one, and its certificate
 * has no SCTs, so CT passes it only where it has no say.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class CertificateTransparencyTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun closeAll() = opened.forEach { it.close() }

    /** The three rules reject; the rest is `DEFAULT`'s, so nothing else rejects this chain. */
    private val rejecting: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .rule(Rule.CT_NOT_MET, Outcome.REJECT)
            .rule(Rule.CT_UNVERIFIED, Outcome.REJECT)
            .rule(Rule.CT_LIST_UNUSABLE, Outcome.REJECT)
            .build()

    /** The platform says it ships another certificate alone, so [TestPki]'s CA is one the user added. */
    private val added = SystemAnchors.of(listOf(TestPki.wrongHost.certificate), complete = true)

    private fun revokt(
        logs: Logs,
        system: SystemAnchors?,
        policy: RevoktPolicy = rejecting,
    ): Revokt =
        bare()
            .seed(ScriptedSeed({ TestSeed.bytes }).source)
            .remoteSettings(TestSeed.remoteSettings)
            .http(logs)
            .policy(policy)
            .also {
                it.platformTrust = ScriptedTrust(system)
                it.pollTimer = PollTimer { _, _, _ -> null }
                it.clock =
                    object : Clock {
                        override fun now(): Instant = Instant.fromEpochMilliseconds(TestSeed.nowMillis)
                    }
            }.build()
            .also { opened += it }

    private fun Revokt.verdict(): Verdict =
        evaluator.evaluate(
            EvaluationRequest
                .Builder()
                .presented(testChain.map { it.encoded })
                .nowMillis(TestSeed.nowMillis)
                .build(),
        )

    private fun Verdict.ct(): CtStatus? = findings.filterIsInstance<Finding.Ct>().singleOrNull()?.status

    @Test
    fun `a trust manager rejects a certificate without SCTs once the list is there, and says it saw no TLS SCTs`() {
        val revokt = revokt(Logs(), system = null).also { it.start() }
        val v = assertIs<Verdict.Rejected>(revokt.verdict())
        assertEquals(CtStatus.TLS_SCTS_NOT_OBSERVED to Rule.CT_UNVERIFIED, v.ct() to v.rejectingRule)
        assertFailsWith<CertificateException> { revokt.trustManager.checkServerTrusted(testChain, "UNKNOWN") }
        assertEquals(1, revokt.counters().rejects[Rule.CT_UNVERIFIED])
    }

    @Test
    fun `a certificate under an added root is never judged, also by a policy set later`() {
        for (logs in listOf(Logs(), Logs(fails = true))) {
            val revokt = revokt(logs, added, RevoktPolicy.DEFAULT).also { it.start() }
            for (policy in listOf(RevoktPolicy.DEFAULT, rejecting)) {
                revokt.policy = policy
                val v = assertIs<Verdict.Accepted>(revokt.verdict())
                assertNull(v.ct())
                assertTrue(v.firedRules.none { it in CT_RULES }, "${v.firedRules}")
                revokt.trustManager.checkServerTrusted(testChain, "UNKNOWN")
            }
        }
    }

    @Test
    fun `CT accepts while the first list is awaited, and a first sync that fails ends in CT_LIST_UNUSABLE`() {
        for (fails in listOf(false, true)) {
            val logs = Logs(fails, held = true)
            val revokt = revokt(logs, system = null)
            val starter = thread(name = "ct-start") { revokt.start() }
            assertTrue(logs.entered.await(10, TimeUnit.SECONDS), "the first sync did not reach ct-logs")
            revokt.trustManager.checkServerTrusted(testChain, "UNKNOWN")
            assertNull(revokt.verdict().ct(), "pending")
            logs.release.countDown()
            starter.join(10_000)
            val v = assertIs<Verdict.Rejected>(revokt.verdict())
            assertEquals(if (fails) Rule.CT_LIST_UNUSABLE else Rule.CT_UNVERIFIED, v.rejectingRule)
        }
    }

    /** The recorded feed, whose `ct-logs` changeset [fails] or is [held] until [release]. */
    private class Logs(
        private val fails: Boolean = false,
        held: Boolean = false,
    ) : HttpFetcher {
        private val fixture = TestSeed.FixtureFetcher()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(if (held) 1 else 0)

        override fun fetch(request: FetchRequest): FetchResponse {
            if ("/ct-logs/" in request.url) {
                entered.countDown()
                release.await(30, TimeUnit.SECONDS)
                if (fails) return FetchResponse.Builder().status(503).build()
            }
            return fixture.fetch(request)
        }
    }

    private companion object {
        val CT_RULES = setOf(Rule.CT_NOT_MET, Rule.CT_UNVERIFIED, Rule.CT_LIST_UNUSABLE)
    }
}
