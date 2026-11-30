// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The factory lock (spec §5.1 "Trust managers per delegate", trust-managers.md; §5.1 lifecycle): `start()` holds it for
 * its synchronous part but releases it around the sole-seed decode, so `revokt.trustManager` waits only for its short
 * holds, and a trust manager created during the decode gets its snapshot from `start()` before the flip. The
 * per-delegate registry rows are #368's. Each test builds a real seed ([TestSeed]) and holds its decode in the engine's
 * `prepare`.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class TrustManagerRegistryTest {
    private val opened = ArrayList<Revokt>()
    private val release = CountDownLatch(1)

    @AfterTest
    fun closeAll() {
        release.countDown()
        opened.forEach { it.close() }
    }

    /** The sole-seed configuration over [trust], whose decode signals [decoding] and waits for [release] in `prepare`. */
    private fun heldDecode(
        trust: ScriptedTrust,
        decoding: CountDownLatch,
    ): Pair<Revokt, CountingEngine> {
        val engine =
            CountingEngine({
                decoding.countDown()
                release.await()
            })
        val builder = TestSeed.soleSeed(ScriptedSeed({ TestSeed.bytes }), engine)
        builder.platformTrust = trust
        return builder.build().also { opened += it } to engine
    }

    @Test
    fun `fixture h trustManager racing a sole-seed start returns before the decode ends, start builds its snapshot`() {
        val decoding = CountDownLatch(1)
        val (revokt, engine) = heldDecode(ScriptedTrust(), decoding)
        val failure = AtomicReference<Throwable?>()
        val starter = thread(name = "registry-start") { failure.set(runCatching { revokt.start() }.exceptionOrNull()) }
        assertTrue(decoding.await(30, TimeUnit.SECONDS), "the decode reached prepare")
        // On another thread, so a lock held through the decode fails this test instead of hanging it.
        val read = AtomicReference<RevoktTrustManager>()
        val reader = thread(name = "registry-read") { read.set(revokt.trustManager) }
        reader.join(10_000)
        val manager = assertNotNull(read.get(), "trustManager returned while the decode was held")
        assertEquals(0, engine.activates.get(), "before the decode completed")
        assertNull(manager.anchors, "created in CREATED: no snapshot yet")
        release.countDown()
        starter.join(30_000)
        assertNull(failure.get())
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
        assertNotNull(manager.anchors, "start() built the gap instance's snapshot before the flip")
        assertSame(manager, revokt.trustManager)
        assertEquals(1, engine.prepares.get())
        assertEquals(1, engine.activates.get())
    }

    @Test
    fun `fixture h a trustManager racing start is built by exactly one of the two, never left without a snapshot`() {
        // Before the decode (start builds it first), during it (start builds it after the decode), after the flip (its
        // own creation builds it): each instance has a snapshot once both have returned, and the anchor set was read
        // once per instance, by one of the two.
        for (phase in listOf("before", "during", "after")) {
            val reads = AtomicInteger()
            val trust = ScriptedTrust { listOf(TestPki.ca).also { reads.incrementAndGet() } }
            val decoding = CountDownLatch(1)
            val gate = CountDownLatch(1)
            val engine =
                CountingEngine({
                    decoding.countDown()
                    gate.await()
                })
            val builder = TestSeed.soleSeed(ScriptedSeed({ TestSeed.bytes }), engine)
            builder.platformTrust = trust
            val revokt = builder.build().also { opened += it }
            if (phase == "before") revokt.trustManager
            val starter = thread(name = "registry-start-$phase") { revokt.start() }
            assertTrue(decoding.await(30, TimeUnit.SECONDS))
            if (phase == "during") revokt.trustManager
            gate.countDown()
            starter.join(30_000)
            assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
            val manager = revokt.trustManager
            assertNotNull(manager.anchors, phase)
            // start()'s own build of the default delegate's index is the one read when no instance exists yet.
            assertEquals(1, reads.get(), "$phase: the anchor set is read once, by start() or by the creation")
        }
    }

    @Test
    fun `start and close from a thread holding the factory lock throw`() {
        // A delegate whose anchors are read under the factory lock (the trust manager's creation in STARTED, when
        // start() built no index) and that calls start() or close() back.
        val calls: List<Pair<String, (Revokt) -> Unit>> = listOf("start" to { it.start() }, "close" to { it.close() })
        for ((name, call) in calls) {
            val thrown = AtomicReference<Throwable?>()
            lateinit var revokt: Revokt
            var started = false
            val trust =
                ScriptedTrust {
                    if (started) thrown.set(runCatching { call(revokt) }.exceptionOrNull())
                    if (started) listOf(TestPki.ca) else emptyList()
                }
            val stub = StubEngine()
            val builder = bare().enforcement(Enforcement.OBSERVE).revocationEngine(stub)
            builder.platformTrust = trust
            revokt = builder.build().also { opened += it }
            revokt.start()
            started = true
            assertNotNull(revokt.trustManager.anchors)
            val e = thrown.get()
            assertTrue(e is IllegalStateException && "holding the factory lock" in e.message.orEmpty(), "$name: $e")
            assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow, "$name: nothing started or closed")
            assertEquals(0, stub.closes)
        }
    }
}
