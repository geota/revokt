// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktListener
import dev.revokt.RevoktState
import dev.revokt.jsse.fetch.TestPki
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.junit.jupiter.api.Timeout
import java.lang.ref.Reference
import java.lang.ref.ReferenceQueue
import java.lang.ref.WeakReference
import java.net.Socket
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManager
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The factory lock (spec §5.1 "Trust managers per delegate", trust-managers.md; §5.1 lifecycle): `start()` holds it for
 * its synchronous part but releases it around the sole-seed decode, so `revokt.trustManager` waits only for its short
 * holds, and a trust manager created during the decode gets its snapshot from `start()` before the flip; and the
 * registry itself: one instance per delegate (`===`), the cap, the `WeakReference` eviction and the `ReferenceQueue`
 * purge, the failed build that registers nothing, the re-entrance check and the `sslContext` memo. The lock rows build
 * a real seed ([TestSeed]) and hold its decode in the engine's `prepare`; the registry rows run on [PerDelegateTrust].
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
        assertNull(revokt.servedCrlite, "before the decode completed")
        assertNull(manager.anchors, "created in CREATED: no snapshot yet")
        release.countDown()
        starter.join(30_000)
        assertNull(failure.get())
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
        assertNotNull(manager.anchors, "start() built the gap instance's snapshot before the flip")
        assertSame(manager, revokt.trustManager)
        assertEquals(1, engine.prepares.get())
        assertNotNull(revokt.servedCrlite)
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

    // The registry (spec §5.1 "Trust managers per delegate", trust-managers.md; §4 trustManager(delegate), sslContext).

    /** A started instance over [PerDelegateTrust] (`OBSERVE`, a stub engine, no data), with [cap] as the cap. */
    private fun registryRevokt(
        cap: Int? = null,
        started: Boolean = true,
        references: ReferenceFactory? = null,
        refreshTimer: PollTimer? = null,
    ): Revokt {
        val builder = bare().enforcement(Enforcement.OBSERVE).revocationEngine(StubEngine())
        builder.platformTrust = PerDelegateTrust()
        refreshTimer?.let { builder.refreshTimer = it }
        cap?.let(builder::maxTrustManagers)
        val revokt = builder.build().also { opened += it }
        references?.let { revokt.registry.references = it }
        if (started) revokt.start()
        return revokt
    }

    /** A reference seam that keeps every reference it makes, registered on the queue unless [queued] is false. */
    private class KeptReferences(
        private val queued: Boolean = true,
    ) : ReferenceFactory {
        val made: MutableList<WeakReference<RevoktTrustManager>> = Collections.synchronizedList(ArrayList())

        override fun reference(
            manager: RevoktTrustManager,
            queue: ReferenceQueue<RevoktTrustManager>,
        ): WeakReference<RevoktTrustManager> =
            (if (queued) WeakReference(manager, queue) else WeakReference(manager)).also { made += it }
    }

    /** A trust manager over [delegate] that no local keeps: only the returned reference reaches it. */
    private fun dropped(
        revokt: Revokt,
        delegate: X509TrustManager,
    ): WeakReference<RevoktTrustManager> = WeakReference(revokt.trustManager(delegate))

    /** Collects until [ref] has cleared, within a bound (a GC-dependent row: a bounded `System.gc()` loop). */
    private fun collect(
        ref: WeakReference<*>,
        then: () -> Unit = {},
    ) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        while (ref.get() != null) {
            if (System.nanoTime() > deadline) fail("the referent was never collected: something holds it strongly")
            @Suppress("ExplicitGarbageCollectionCall") // A GC-dependent row: a bounded collection loop.
            System.gc()
            then()
        }
    }

    /** A trust manager over [delegate] with a rebuild requested; only the returned reference reaches the instance. */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    private fun droppedWithRefresh(
        revokt: Revokt,
        delegate: X509TrustManager,
    ): Pair<WeakReference<RevoktTrustManager>, CompletableFuture<Void>> =
        revokt.trustManager(delegate).let { WeakReference(it) to it.refreshAnchors() }

    /**
     * A trust manager over [delegate] whose first rebuild ended and whose second is deferred, its timer task held by the
     * test's timer; only the returned reference reaches the instance.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    private fun droppedWithDeferredRefresh(
        revokt: Revokt,
        delegate: X509TrustManager,
    ): Pair<WeakReference<RevoktTrustManager>, CompletableFuture<Void>> =
        revokt.trustManager(delegate).let {
            it.refreshAnchors().get(30, TimeUnit.SECONDS)
            WeakReference(it) to it.refreshAnchors()
        }

    @Test
    fun `a deferred rebuild holds its trust manager weakly - a dropped one is collected, its timer reads nothing`() {
        val timers = Collections.synchronizedList(ArrayList<Runnable>())
        val revokt = registryRevokt(refreshTimer = PollTimer { _, _, task -> null.also { timers += task } })
        val reads = AtomicInteger()
        val delegate = ScriptedDelegate({ arrayOf(TestPki.ca).also { reads.incrementAndGet() } })
        val (ref, deferred) = droppedWithDeferredRefresh(revokt, delegate)
        assertEquals(1, timers.size, "the second rebuild is deferred, its timer task held")
        collect(ref)
        assertEquals(0, revokt.counters().trustManagerCount, "a collected instance does not count toward the cap")
        val atTimer = reads.get()
        timers.single().run()
        // The timer queues the rebuild, which get()s its reference, finds it cleared, and reads nothing.
        val e = assertFailsWith<java.util.concurrent.ExecutionException> { deferred.get(30, TimeUnit.SECONDS) }
        assertEquals("the trust manager was collected", e.cause?.message)
        assertEquals(atTimer, reads.get())
        Reference.reachabilityFence(delegate)
    }

    /**
     * A trust manager over [delegate] with a rebuild requested (queued behind another) and a second call deferred behind
     * it; only the returned reference reaches the instance.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    private fun droppedWithWaiter(
        revokt: Revokt,
        delegate: X509TrustManager,
    ): Triple<WeakReference<RevoktTrustManager>, CompletableFuture<Void>, CompletableFuture<Void>> =
        revokt.trustManager(delegate).let { Triple(WeakReference(it), it.refreshAnchors(), it.refreshAnchors()) }

    @Test
    fun `a collected trust manager's queued rebuild also fails the rebuild deferred behind it, without close()`() {
        val timers = Collections.synchronizedList(ArrayList<Runnable>())
        val revokt = registryRevokt(refreshTimer = PollTimer { _, _, task -> null.also { timers += task } })
        val reading = CountDownLatch(1)
        val holder =
            revokt.trustManager(
                ScriptedDelegate({
                    if (Thread.currentThread().name.startsWith("revokt-loader")) {
                        reading.countDown()
                        release.await(30, TimeUnit.SECONDS)
                    }
                    arrayOf(TestPki.ca)
                }),
            )
        val holding = holder.refreshAnchors()
        assertTrue(reading.await(30, TimeUnit.SECONDS))
        val (ref, queued, deferred) = droppedWithWaiter(revokt, ScriptedDelegate())
        assertTrue(queued !== deferred)
        collect(ref)
        release.countDown()
        holding.get(30, TimeUnit.SECONDS)
        for (future in listOf(queued, deferred)) {
            val e = assertFailsWith<java.util.concurrent.ExecutionException> { future.get(30, TimeUnit.SECONDS) }
            assertEquals("the trust manager was collected", e.cause?.message)
        }
        assertEquals(emptyList(), timers, "the deferred rebuild was failed, never timed")
        Reference.reachabilityFence(holder)
    }

    @Test
    fun `a rebuild queued on the loader holds its trust manager weakly - a dropped one is collected`() {
        val revokt = registryRevokt()
        val reading = CountDownLatch(1)
        // A rebuild of another instance holds the loader, so the dropped one's rebuild stays queued behind it.
        val holder =
            revokt.trustManager(
                ScriptedDelegate({
                    if (Thread.currentThread().name.startsWith("revokt-loader")) {
                        reading.countDown()
                        release.await(30, TimeUnit.SECONDS)
                    }
                    arrayOf(TestPki.ca)
                }),
            )
        val holding = holder.refreshAnchors()
        assertTrue(reading.await(30, TimeUnit.SECONDS))
        val (ref, queued) = droppedWithRefresh(revokt, ScriptedDelegate())
        collect(ref)
        release.countDown()
        holding.get(30, TimeUnit.SECONDS)
        // The queued task get()s its reference, finds it cleared, and rebuilds nothing.
        val e = assertFailsWith<java.util.concurrent.ExecutionException> { queued.get(30, TimeUnit.SECONDS) }
        assertTrue(e.cause is IllegalStateException, "${e.cause}")
        Reference.reachabilityFence(holder)
    }

    @Test
    fun `the same delegate twice is one instance, counted once, and an equal delegate is another`() {
        val revokt = registryRevokt()
        val d = ScriptedDelegate()
        val first = revokt.trustManager(d)
        assertSame(first, revokt.trustManager(d))
        assertEquals(1, revokt.counters().trustManagerCount)
        // A delegate equal to every other (a hostile equals): identity, not equals(), finds the instance.
        val equalA = ScriptedDelegate(equalsEverything = true)
        val equalB = ScriptedDelegate(equalsEverything = true)
        val a = revokt.trustManager(equalA)
        val b = revokt.trustManager(equalB)
        assertNotSame(a, b)
        assertEquals(3, revokt.counters().trustManagerCount)
        // The default delegate passed explicitly is revokt.trustManager, counted once.
        val default = revokt.trustManager
        assertSame(default, revokt.trustManager(revokt.config.defaultDelegate))
        assertEquals(4, revokt.counters().trustManagerCount)
        assertNotNull(first.anchors, "created in STARTED: its own snapshot")
        // The registry holds its instances weakly: these locals keep them live through the counts above.
        Reference.reachabilityFence(a)
        Reference.reachabilityFence(b)
    }

    @Test
    fun `fixture h the cap throws at maxTrustManagers + 1 live instances, lowered and raised`() {
        for (cap in listOf(1, 2, MAX_TRUST_MANAGERS, MAX_TRUST_MANAGERS + 4)) {
            val revokt = registryRevokt(if (cap == MAX_TRUST_MANAGERS) null else cap)
            val kept = (1..cap).map { revokt.trustManager(ScriptedDelegate()) }
            assertEquals(cap, revokt.counters().trustManagerCount)
            val e = assertFailsWith<IllegalStateException> { revokt.trustManager(ScriptedDelegate()) }
            assertEquals("$cap live trust managers; close clients or reuse delegates", e.message)
            assertEquals(cap, revokt.counters().trustManagerCount, "a refused creation registers nothing")
            // A delegate that has its instance is still found at the cap.
            assertSame(kept.last(), revokt.trustManager(kept.last().platformDelegate))
            Reference.reachabilityFence(kept)
        }
    }

    @Test
    fun `fixture h maxTrustManagers = 2, the third delegate throws until the second is dropped and collected`() {
        // References never registered on the queue: the third creation succeeds only because the cap evicts cleared
        // referents itself, without waiting for the ReferenceQueue.
        val kept = KeptReferences(queued = false)
        val revokt = registryRevokt(cap = 2, references = kept)
        val first = revokt.trustManager(ScriptedDelegate())
        val second = dropped(revokt, ScriptedDelegate())
        val third = ScriptedDelegate()
        assertFailsWith<IllegalStateException> { revokt.trustManager(third) }
        assertEquals(2, revokt.counters().trustManagerCount)
        collect(second)
        val created = revokt.trustManager(third)
        assertNotNull(created.anchors)
        assertEquals(2, revokt.counters().trustManagerCount)
        assertSame(first, revokt.trustManager(first.platformDelegate))
        Reference.reachabilityFence(created)
    }

    @Test
    fun `a reference cleared through the seam and never delivered to the queue frees its slot`() {
        val kept = KeptReferences(queued = false)
        val revokt = registryRevokt(cap = 2, references = kept)
        val first = revokt.trustManager(ScriptedDelegate())
        val held = revokt.trustManager(ScriptedDelegate())
        assertFailsWith<IllegalStateException> { revokt.trustManager(ScriptedDelegate()) }
        kept.made.first { it.get() === held }.clear()
        assertEquals(1, revokt.counters().trustManagerCount)
        val next = revokt.trustManager(ScriptedDelegate())
        assertEquals(2, revokt.counters().trustManagerCount)
        Reference.reachabilityFence(first)
        Reference.reachabilityFence(held)
        Reference.reachabilityFence(next)
    }

    @Test
    fun `a dropped trust manager delivered to the queue while its delegate is reachable is purged at the next call`() {
        val revokt = registryRevokt()
        val keeper = revokt.trustManager(ScriptedDelegate())
        val delegate = ScriptedDelegate()
        val ref = dropped(revokt, delegate)
        assertEquals(2, revokt.registry.size())
        // Below the cap nothing but the queue's drain removes an entry: each factory call drains it.
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        while (revokt.registry.size() != 1) {
            if (System.nanoTime() > deadline) fail("the cleared entry was never purged; cleared: ${ref.get() == null}")
            @Suppress("ExplicitGarbageCollectionCall") // A GC-dependent row: a bounded collection loop.
            System.gc()
            revokt.trustManager(keeper.platformDelegate)
        }
        assertEquals(1, revokt.counters().trustManagerCount)
        // The delegate was strongly reachable throughout; a new instance over it is a new registration.
        val again = revokt.trustManager(delegate)
        assertEquals(2, revokt.registry.size())
        Reference.reachabilityFence(keeper)
        Reference.reachabilityFence(again)
    }

    @Test
    fun `fixture h trustManager in STARTED over a throwing or empty anchor set throws and registers nothing`() {
        val failing: List<Pair<String, () -> Array<X509Certificate>?>> =
            listOf("throwing" to { error("trust store unreadable") }, "empty" to { emptyArray() }, "null" to { null })
        for ((name, anchors) in failing) {
            val revokt = registryRevokt()
            val bad = ScriptedDelegate(anchors)
            assertFailsWith<IllegalStateException>(name) { revokt.trustManager(bad) }
            assertEquals(0, revokt.counters().trustManagerCount, name)
            assertEquals(0, revokt.registry.size(), "$name: nothing registered")
            assertFailsWith<IllegalStateException>(name) { revokt.sslContext(bad) }
            assertEquals(0, revokt.contexts.size(), "$name: no sslContext memo entry")
            assertEquals(0, revokt.counters().trustManagerCount, name)
            val good = revokt.trustManager(ScriptedDelegate())
            assertNotNull(good.anchors, name)
            assertEquals(1, revokt.counters().trustManagerCount, name)
            Reference.reachabilityFence(good)
        }
    }

    @Test
    fun `a failed build is not memoised, and the next call for the same delegate builds again`() {
        val revokt = registryRevokt()
        val reads = AtomicInteger()
        val delegate = ScriptedDelegate({ if (reads.incrementAndGet() == 1) error("once") else arrayOf(TestPki.ca) })
        assertFailsWith<IllegalStateException> { revokt.trustManager(delegate) }
        val manager = revokt.trustManager(delegate)
        assertEquals(2, reads.get(), "built again")
        assertNotNull(manager.anchors)
        assertSame(manager, revokt.trustManager(delegate))
        assertEquals(2, reads.get(), "then found, not built")
    }

    @Test
    fun `trustManager from inside a delegate's getAcceptedIssuers that would create an instance throws`() {
        val revokt = registryRevokt()
        val existing = revokt.trustManager(ScriptedDelegate())
        val thrown = AtomicReference<Throwable?>()
        val found = AtomicReference<RevoktTrustManager?>()
        lateinit var self: ScriptedDelegate
        self =
            ScriptedDelegate({
                // An existing instance is found; a new one, for another delegate or for this one, throws.
                found.set(revokt.trustManager(existing.platformDelegate))
                thrown.set(runCatching { revokt.trustManager(ScriptedDelegate()) }.exceptionOrNull())
                assertEquals(
                    "re-entrant trustManager() from a delegate",
                    runCatching { revokt.trustManager(self) }.exceptionOrNull()?.message,
                )
                arrayOf(TestPki.ca)
            })
        val built = revokt.trustManager(self)
        assertNotNull(built.anchors)
        assertSame(existing, found.get())
        val e = thrown.get()
        assertTrue(e is IllegalStateException, "$e")
        assertEquals("re-entrant trustManager() from a delegate", e.message)
        assertEquals(2, revokt.counters().trustManagerCount, "the re-entrant calls registered nothing")
        Reference.reachabilityFence(existing)
        Reference.reachabilityFence(built)
    }

    @Test
    fun `two concurrent trustManager calls for one delegate return the same instance, built once`() {
        val revokt = registryRevokt()
        val building = CountDownLatch(1)
        val release = CountDownLatch(1)
        val reads = AtomicInteger()
        val delegate =
            ScriptedDelegate({
                reads.incrementAndGet()
                building.countDown()
                release.await()
                arrayOf(TestPki.ca)
            })
        val a = AtomicReference<RevoktTrustManager>()
        val b = AtomicReference<RevoktTrustManager>()
        val first = thread(name = "registry-a") { a.set(revokt.trustManager(delegate)) }
        assertTrue(building.await(30, TimeUnit.SECONDS))
        val second = thread(name = "registry-b") { b.set(revokt.trustManager(delegate)) }
        // The second waits on the factory lock while the first builds.
        awaitParked(second)
        release.countDown()
        first.join(30_000)
        second.join(30_000)
        assertSame(a.get(), b.get())
        assertNotNull(a.get())
        assertEquals(1, reads.get())
        assertEquals(1, revokt.counters().trustManagerCount)
    }

    @Test
    fun `fixture h start over three pre-start instances whose second delegate throws once`() {
        val revokt = registryRevokt(started = false)
        val throwOnce = AtomicInteger()
        val managers =
            listOf(
                revokt.trustManager(ScriptedDelegate()),
                revokt.trustManager(
                    ScriptedDelegate({ if (throwOnce.incrementAndGet() == 1) error("once") else arrayOf(TestPki.ca) }),
                ),
                revokt.trustManager(ScriptedDelegate()),
            )
        assertFailsWith<IllegalStateException> { revokt.start() }
        assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
        managers.forEach { assertNull(it.anchors, "a start() that throws discards the snapshots it built") }
        revokt.start()
        assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
        managers.forEach { assertNotNull(it.anchors) }
        assertEquals(3, revokt.counters().trustManagerCount)
        Reference.reachabilityFence(managers)
    }

    @Test
    fun `fixture h a trustManager for a delegate racing start is built by exactly one of the two`() {
        // As the default delegate's row above, for another delegate: before the decode, during it, after the flip.
        for (phase in listOf("before", "during", "after")) {
            val reads = AtomicInteger()
            val delegate = ScriptedDelegate({ arrayOf(TestPki.ca).also { reads.incrementAndGet() } })
            val decoding = CountDownLatch(1)
            val gate = CountDownLatch(1)
            val engine =
                CountingEngine({
                    decoding.countDown()
                    gate.await()
                })
            val builder = TestSeed.soleSeed(ScriptedSeed({ TestSeed.bytes }), engine)
            builder.platformTrust = PerDelegateTrust()
            val revokt = builder.build().also { opened += it }
            // Kept, so the instance start() gave a snapshot is the one the later call finds.
            var early: RevoktTrustManager? = null
            if (phase == "before") early = revokt.trustManager(delegate)
            val starter = thread(name = "registry-start-$phase") { revokt.start() }
            assertTrue(decoding.await(30, TimeUnit.SECONDS))
            if (phase == "during") early = revokt.trustManager(delegate)
            gate.countDown()
            starter.join(30_000)
            assertEquals(RevoktLifecycle.STARTED, revokt.lifecycleNow)
            val manager = revokt.trustManager(delegate)
            assertNotNull(manager.anchors, phase)
            assertEquals(1, reads.get(), "$phase: the anchor set is read once, by start() or by the creation")
            early?.let { assertSame(it, manager, phase) }
            Reference.reachabilityFence(early)
        }
    }

    @Test
    fun `sslContext is memoised by delegate and key managers, by identity`() {
        val revokt = registryRevokt()
        val d = ScriptedDelegate()
        val km = keyManagers()
        val other = keyManagers()
        val context = revokt.sslContext(d, km)
        assertSame(context, revokt.sslContext(d, km))
        assertSame(context, revokt.sslContext(d, km.copyOf()), "the same key managers in another array")
        // The memo holds contexts weakly: each is kept in a local until the fence below.
        val withOther = revokt.sslContext(d, other)
        assertNotSame(context, withOther, "another key manager at index 0")
        val withNull = revokt.sslContext(d, null)
        val withEmpty = revokt.sslContext(d, emptyArray())
        assertNotSame(withNull, withEmpty, "null and empty are distinct")
        assertSame(withNull, revokt.sslContext(d))
        val otherDelegate = revokt.sslContext(ScriptedDelegate(), km)
        assertNotSame(context, otherDelegate, "another delegate")
        // A null delegate is the default delegate's, so revokt.trustManager.
        val default = revokt.sslContext()
        assertSame(default, revokt.sslContext(revokt.config.defaultDelegate))
        assertEquals(3, revokt.counters().trustManagerCount, "d, the other delegate and the default")
        assertEquals("TLS", context.protocol)
        Reference.reachabilityFence(listOf(context, withOther, withNull, withEmpty, otherDelegate, default))
    }

    @Test
    fun `a dropped context is collected, and after close no context is memoised`() {
        val revokt = registryRevokt()
        val d = ScriptedDelegate()
        val ref = WeakReference(revokt.sslContext(d))
        assertEquals(1, revokt.contexts.size())
        collect(ref)
        // The cleared entry is purged by a later factory call, once the queue has delivered it.
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        while (revokt.contexts.size() != 0) {
            if (System.nanoTime() > deadline) fail("the collected context's entry was never purged")
            revokt.trustManager(d)
        }
        assertNotNull(revokt.sslContext(d))
        assertEquals(1, revokt.contexts.size())
        revokt.close()
        assertEquals(0, revokt.contexts.size(), "close() drops every context")
        assertNotSame(revokt.sslContext(d), revokt.sslContext(d), "created after close(): not memoised")
        assertEquals(0, revokt.contexts.size())
    }

    @Test
    fun `the loader holds no strong reference to a dropped trust manager, which is collected while it runs`() {
        val revokt = registryRevokt()
        val loader = "revokt-loader-${revokt.config.sequence}"
        assertTrue(Thread.getAllStackTraces().keys.any { it.name == loader && it.isAlive }, "the loader runs")
        val ref = dropped(revokt, ScriptedDelegate())
        collect(ref)
        assertEquals(0, revokt.counters().trustManagerCount)
    }

    @Test
    fun `a collector and a listener calling trustManager inside start's publishes do not wait for the lock`() {
        // Each runs inline on the publishing thread (start()'s, at its STARTED publish) and calls trustManager(d) from
        // another thread, which returns only if start() no longer holds the factory lock.
        val loaderHeld = CountDownLatch(1)
        val seed =
            ScriptedSeed({ headerSeed() }) {
                if (Thread.currentThread().name.startsWith("revokt-loader")) loaderHeld.await(30, TimeUnit.SECONDS)
            }
        val builder = bare().seed(seed.source).enforcement(Enforcement.OBSERVE).revocationEngine(StubEngine())
        builder.platformTrust = PerDelegateTrust()
        val revokt = builder.build().also { opened += it }
        val fromCollector = CompletableFuture<Boolean>()
        val fromListener = CompletableFuture<Boolean>()

        fun reach(done: CompletableFuture<Boolean>) {
            if (done.isDone) return
            val call = CompletableFuture.supplyAsync { revokt.trustManager(ScriptedDelegate()) }
            done.complete(runCatching { call.get(2, TimeUnit.SECONDS) }.isSuccess)
        }

        @Suppress("InjectDispatcher") // The inline dispatcher is the point of the test.
        val collector =
            CoroutineScope(Dispatchers.Unconfined).launch {
                revokt.state.collect { if (it.lifecycle == RevoktLifecycle.STARTED) reach(fromCollector) }
            }
        revokt.addListener(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) = Unit

                override fun onStateChanged(state: RevoktState) {
                    if (state.lifecycle == RevoktLifecycle.STARTED) reach(fromListener)
                }
            },
        ) { it.run() }
        try {
            revokt.start()
            assertTrue(fromCollector.get(10, TimeUnit.SECONDS), "the collector's trustManager(d) waited for the lock")
            assertTrue(fromListener.get(10, TimeUnit.SECONDS), "the listener's trustManager(d) waited for the lock")
        } finally {
            collector.cancel()
            loaderHeld.countDown()
        }
    }

    /** One key manager from the test PKI's server key store, in an array of its own. */
    private fun keyManagers(): Array<KeyManager> {
        val store = KeyStore.getInstance("PKCS12")
        store.load(null, null)
        store.setKeyEntry(
            "leaf",
            TestPki.loopback.keys.private,
            PASSWORD,
            arrayOf(TestPki.loopback.certificate, TestPki.ca),
        )
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(store, PASSWORD)
        return kmf.keyManagers
    }

    private companion object {
        val PASSWORD = "test".toCharArray()
    }
}

/**
 * A platform trust whose anchors are each delegate's own `getAcceptedIssuers()`, as `JvmPlatformTrust`'s are, with
 * [TestPki]'s recording delegate as the default.
 */
internal class PerDelegateTrust : PlatformTrust {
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

    override fun anchors(delegate: X509TrustManager): List<X509Certificate> =
        delegate.acceptedIssuers?.toList().orEmpty()
}

/**
 * A delegate over [TestPki]'s PKIX trust manager, whose `getAcceptedIssuers()` is [anchors] (the test CA by default),
 * with an `equals` that holds for every other such delegate when [equalsEverything], so the registry is shown to match
 * by identity.
 */
internal class ScriptedDelegate(
    private val anchors: () -> Array<X509Certificate>? = { arrayOf(TestPki.ca) },
    private val equalsEverything: Boolean = false,
) : X509ExtendedTrustManager() {
    private val platform: X509ExtendedTrustManager = TestPki.recordingTrustManager()

    /** The 2-arg server checks, in order: what `Revokt.evaluate` calls with authType `UNKNOWN`. */
    val authTypes: MutableList<String?> = Collections.synchronizedList(ArrayList())

    /** What the 2-arg server check throws instead of asking the platform; null: the platform answers. */
    @Volatile
    var rejects: CertificateException? = null

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ) {
        authTypes += authType
        rejects?.let { throw it }
        platform.checkServerTrusted(chain, authType)
    }

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ): Unit = platform.checkServerTrusted(chain, authType, socket)

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ): Unit = platform.checkServerTrusted(chain, authType, engine)

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = platform.checkClientTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ): Unit = platform.checkClientTrusted(chain, authType, socket)

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ): Unit = platform.checkClientTrusted(chain, authType, engine)

    // A delegate may return null; the platform trust reads it as the empty set.
    override fun getAcceptedIssuers(): Array<X509Certificate>? = anchors()

    override fun equals(other: Any?): Boolean = (equalsEverything && other is ScriptedDelegate) || this === other

    override fun hashCode(): Int = if (equalsEverything) 0 else System.identityHashCode(this)
}
