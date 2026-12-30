// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.JvmStorage
import dev.revokt.Outcome
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Spec §5.1 "Readiness" and ct-logs.md "Readiness": flow step 0 waits for every dataset but the Certificate Transparency
 * log list, so its fetch, the last of the first sync, holds no handshake.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class CtLogsReadinessTest {
    private val opened = ArrayList<Revokt>()
    private val holds = ArrayList<CountDownLatch>()
    private val chain: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate, TestPki.ca)

    /** `needsData` through `NO_ISSUER` (spec §5.1 flow step 0). */
    private val waits: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .rule(Rule.NO_DATA, Outcome.ALLOW)
            .rule(Rule.NO_ISSUER, Outcome.REJECT)
            .build()

    @AfterTest
    fun closeAll() {
        holds.forEach { it.countDown() }
        opened.forEach { it.close() }
    }

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    /**
     * An instance over [dir] and the test source, its `ct-logs` changeset held by [feed], in a policy whose handshakes
     * wait for data.
     */
    private fun withLogsHeld(
        dir: Path,
        feed: HeldLogs,
    ): Revokt =
        bare()
            .seed(ScriptedSeed({ TestSeed.bytes }).source)
            .remoteSettings(TestSeed.remoteSettings)
            .http(feed)
            .enforcement(Enforcement.OBSERVE)
            .policy(waits)
            .initialDataWaitMillis(30_000)
            .storage(JvmStorage.directory(dir))
            .also {
                it.platformTrust = ReadinessTrust()
                it.pollTimer = PollTimer { _, _, _ -> null }
                it.clock =
                    object : Clock {
                        override fun now(): Instant = Instant.fromEpochMilliseconds(TestSeed.nowMillis)
                    }
            }.open()

    /** A handshake while [feed] holds the log list: no wait, `CT_LOGS` alone pending. */
    private fun assertNoWaitForLogs(
        revokt: Revokt,
        feed: HeldLogs,
    ) {
        val starter = thread(name = "readiness-start") { revokt.start() }
        assertTrue(feed.entered.await(10, TimeUnit.SECONDS), "the first sync did not reach ct-logs")
        revokt.trustManager.checkServerTrusted(chain, "UNKNOWN", null as Socket?)
        val counters = revokt.counters()
        assertEquals(0, counters.dataWaits)
        val evaluationsWhilePending = counters.evaluationsWhilePending.filterValues { it > 0 }
        assertEquals(mapOf(Dataset.CT_LOGS to 1L), evaluationsWhilePending)
        val pending =
            revokt.state.value.dataStates
                .filterValues { it.pending }
                .keys
        assertEquals(setOf(Dataset.CT_LOGS), pending)
        feed.release.countDown()
        starter.join(10_000)
        assertFalse(starter.isAlive)
    }

    @Test
    fun `a handshake never waits for the CT log list, on a new store or one from before it`(
        @TempDir dir: Path,
    ) {
        val fresh = HeldLogs().also { holds += it.release }
        val first = withLogsHeld(dir, fresh)
        assertNoWaitForLogs(first, fresh)
        first.close()
        // An upgraded store: every other dataset live, and none of the list's files.
        val logs = dir.resolve("ct-logs")
        assertTrue(Files.exists(logs))
        logs.toFile().deleteRecursively()
        val upgraded = HeldLogs().also { holds += it.release }
        assertNoWaitForLogs(withLogsHeld(dir, upgraded), upgraded)
    }

    /** The test source's recorded feed, its `ct-logs` changeset held until [release], [entered] counted down first. */
    private class HeldLogs : HttpFetcher {
        private val fixture = TestSeed.FixtureFetcher()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)

        override fun fetch(request: FetchRequest): FetchResponse {
            if ("/ct-logs/" in request.url) {
                entered.countDown()
                release.await(30, TimeUnit.SECONDS)
            }
            return fixture.fetch(
                FetchRequest
                    .Builder()
                    .url(request.url.substringBefore("&_since="))
                    .maxBodyBytes(request.maxBodyBytes)
                    .build(),
            )
        }
    }
}
