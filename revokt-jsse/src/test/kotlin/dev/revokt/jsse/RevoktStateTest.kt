// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.JvmStorage
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.SyncOutcome
import dev.revokt.WarningCode
import dev.revokt.verify.JcaSignatureVerifier
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Timeout
import java.io.BufferedReader
import java.io.InputStreamReader
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Future
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * `revokt.state` (spec §4 `state`, `RevoktState`, §5.1 "Lifecycle"; test-plan.md "0.3 API rows", `RevoktStateTest`):
 * `ready` false in `CREATED` and true once started with no required dataset (fixture (h)); `start()` returns `Unit`, its
 * diagnostics on `state`; `STORE_LOCKED` and `storageFallback` beside a second process; `lastSync` and
 * `nextSyncAtMillis` after the first sync, published before a `sync()` call completes; a collector sees `CLOSED` after
 * `close()`. The rows over signed seeds and a signed feed are `CrliteRuntimeStateTest`'s (revokt-engine). Each test
 * times out on a separate thread, since `close()` waits uninterruptibly.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktStateTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun release() {
        opened.forEach { it.close() }
    }

    private fun Revokt.Builder.open(): Revokt =
        revocationEngine(StubEngine()).build().also {
            opened += it
        }

    @Test
    fun `publication probe accessors are hidden from Java source`() {
        val methods = Revokt::class.java.declaredMethods
        for (accessor in listOf("getPublicationProbe", "setPublicationProbe")) {
            val method = methods.single { it.name.substringBefore('$') == accessor }
            assertTrue(method.isSynthetic, "$accessor is visible to Java source")
        }
    }

    /** Records each scheduled sync's delay and never fires one. */
    private class Delays : PollTimer {
        val recorded = CopyOnWriteArrayList<Long>()

        override fun schedule(
            loader: ScheduledExecutorService,
            delayMillis: Long,
            task: Runnable,
        ): Future<*>? {
            recorded += delayMillis
            return null
        }
    }

    private class FixedClock(
        val millis: Long,
    ) : Clock {
        override fun now(): Instant = Instant.fromEpochMilliseconds(millis)
    }

    /** A feed whose requests wait for [release], counting down [entered] first, then answer 503. */
    private class Held : HttpFetcher {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)

        override fun fetch(request: FetchRequest): FetchResponse {
            entered.countDown()
            release.await(30, TimeUnit.SECONDS)
            return Down.fetch(request)
        }
    }

    /** A feed that answers every request 503: every sync fails, as one with no reachable server does. */
    private object Down : HttpFetcher {
        override fun fetch(request: FetchRequest): FetchResponse =
            FetchResponse
                .Builder()
                .status(503)
                .body(ByteArray(0))
                .build()
    }

    /** The first published state [predicate] accepts, waited for within a bound. */
    private fun Revokt.awaitState(predicate: (RevoktState) -> Boolean): RevoktState =
        runBlocking { withTimeout(10_000) { state.first(predicate) } }

    private val noneRequired: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    @Test
    fun `fixture h ready is false in CREATED even with no required dataset, and true once started`() {
        val revokt = bare().enforcement(Enforcement.OBSERVE).policy(noneRequired).open()
        val created = revokt.state.value
        assertEquals(RevoktLifecycle.CREATED, created.lifecycle)
        assertFalse(created.ready)
        assertEquals(Enforcement.OBSERVE, created.enforcement)
        assertEquals(emptyList(), created.diagnostics, "nothing is copied in before start()")
        revokt.start()
        val started = revokt.state.value
        assertEquals(RevoktLifecycle.STARTED, started.lifecycle)
        assertTrue(started.ready, "true at once with requiredDatasets empty")
        assertFalse(started.storageFallback)
        assertNull(started.nextSyncAtMillis, "nothing polls")
        assertNull(started.lastSync)
    }

    @Test
    fun `start publishes STARTED itself, while the start task is still running`() {
        val held = CountDownLatch(1)
        // The header is read on the caller; the loader's load of the seed waits until the test releases it.
        val seed =
            ScriptedSeed({ headerSeed() }) { if (Thread.currentThread().name.startsWith("revokt-loader")) held.await() }
        val revokt =
            bare()
                .seed(seed.source)
                .enforcement(Enforcement.OBSERVE)
                .policy(noneRequired)
                .initialDataWaitMillis(0)
                .open()
        try {
            revokt.start()
            assertEquals(RevoktLifecycle.STARTED, revokt.state.value.lifecycle)
            assertTrue(revokt.state.value.ready)
            assertTrue(
                revokt.state.value.dataStates.values
                    .single()
                    .pending,
                "the start task has not ended",
            )
        } finally {
            held.countDown()
        }
    }

    @Test
    fun `ready stays false while a required dataset has no generation, and start returns on the task's final state`() {
        val revokt = bare().seed(ScriptedSeed({ headerSeed() }).source).enforcement(Enforcement.OBSERVE).open()
        revokt.start()
        // The start task ended within initialDataWait, so its final publish is on state when start() returns.
        val state = revokt.state.value
        assertFalse(
            state.dataStates.values
                .single()
                .pending,
        )
        assertFalse(state.ready, "a header-only seed installs nothing")
        assertEquals(RevoktLifecycle.STARTED, state.lifecycle)
        assertEquals(listOf(WarningCode.SEED_UNREADABLE), state.warnings.map { it.code }, "the loader's full load")
    }

    @Test
    fun `the loader publishes after its store step, before the first sync ends`() {
        val seedHeld = CountDownLatch(1)
        val seed =
            ScriptedSeed(
                { headerSeed() },
            ) { if (Thread.currentThread().name.startsWith("revokt-loader")) seedHeld.await() }
        val fetch = Held()
        val revokt =
            bare()
                .seed(seed.source)
                .remoteSettings(remoteSettings())
                .enforcement(Enforcement.OBSERVE)
                .http(fetch)
                .initialDataWaitMillis(0)
                .also { it.pollTimer = Delays() }
                .open()
        try {
            revokt.start()
            assertEquals(emptyList(), revokt.state.value.warnings, "start()'s own publish, before the store step")
            seedHeld.countDown()
            // The store step's load of the header-only seed is unreadable; the first sync's fetch is still held.
            val state = revokt.awaitState { s -> s.warnings.any { it.code == WarningCode.SEED_UNREADABLE } }
            assertTrue(fetch.entered.await(10, TimeUnit.SECONDS))
            assertNull(state.lastSync, "published before the first sync ended")
        } finally {
            seedHeld.countDown()
            fetch.release.countDown()
        }
    }

    @Test
    fun `start publishes after its lock is released, so a collector that runs inline can reach the lock`() {
        val fetch = Held()
        // The loader waits in the seed until the test ends, so start()'s publish is the one the collector sees first.
        val loaderHeld = CountDownLatch(1)
        val seed =
            ScriptedSeed(
                { headerSeed() },
            ) { if (Thread.currentThread().name.startsWith("revokt-loader")) loaderHeld.await() }
        val revokt =
            bare()
                .seed(seed.source)
                .remoteSettings(remoteSettings())
                .enforcement(Enforcement.OBSERVE)
                .http(fetch)
                .also { it.pollTimer = Delays() }
                .open()
        val reached = CompletableFuture<Boolean>()

        // An inline collector runs on the publishing thread: start()'s, at its STARTED publish. From there another
        // thread calls syncAsync(), which takes the start lock; it returns only if start() no longer holds it.
        @Suppress("InjectDispatcher") // The inline dispatcher is the point of the test.
        val collector =
            CoroutineScope(Dispatchers.Unconfined).launch {
                revokt.state.collect { s ->
                    if (s.lifecycle == RevoktLifecycle.STARTED && !reached.isDone) {
                        val call = CompletableFuture.supplyAsync { revokt.syncAsync() }
                        reached.complete(runCatching { call.get(2, TimeUnit.SECONDS) }.isSuccess)
                    }
                }
            }
        try {
            revokt.start()
            assertTrue(reached.get(10, TimeUnit.SECONDS), "syncAsync() blocked on the start lock")
        } finally {
            collector.cancel()
            loaderHeld.countDown()
            fetch.release.countDown()
        }
    }

    @Test
    fun `start returns Unit, with validate's WARNINGs then the S diagnostics on state`() {
        val probe = setOf("1.2.840.10045.4.3.2")
        val verifier =
            object : SignatureVerifier by JcaSignatureVerifier() {
                override fun unsupportedOids(): Set<String> = probe
            }
        val builder = bare().enforcement(Enforcement.OBSERVE).policy(RevoktPolicy.STRICT).signatureVerifier(verifier)
        val revokt = builder.open()
        val returned: Unit = revokt.start()
        assertEquals(Unit, returned)
        val expected =
            revokt.validate(Enforcement.OBSERVE).map { it.code } + DiagnosticCode.UNVERIFIED_REJECTS_WITH_CLASSICAL_GAP
        assertTrue(revokt.validate(Enforcement.OBSERVE).isNotEmpty())
        val state = revokt.state.value
        assertEquals(expected, state.diagnostics.map { it.code })
        assertEquals(probe, state.unsupportedOids)
        // DEFAULT and a verifier with no classical gap: validate()'s WARNINGs alone.
        val plain = bare().enforcement(Enforcement.OBSERVE).open()
        plain.start()
        assertEquals(plain.validate(Enforcement.OBSERVE), plain.state.value.diagnostics)
    }

    @Test
    fun `data-path (e) a second process holding the directory runs this one in memory with STORE_LOCKED on warnings`() {
        val dir = Files.createTempDirectory("revokt-state")
        val root = dir.resolve("revokt")
        val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val holder =
            ProcessBuilder(java, "-cp", System.getProperty("java.class.path"), StoreHolder::class.java.name, "$root")
                .redirectError(ProcessBuilder.Redirect.INHERIT)
                .start()
        try {
            assertEquals(StoreHolder.STARTED, BufferedReader(InputStreamReader(holder.inputStream)).readLine())
            val revokt = bare().enforcement(Enforcement.OBSERVE).also { it.storage(JvmStorage.directory(root)) }.open()
            revokt.start()
            val state = revokt.state.value
            assertTrue(state.storageFallback)
            assertEquals(listOf(WarningCode.STORE_LOCKED), state.warnings.map { it.code })
            assertNull(state.warnings.single().dataset)
            revokt.close()
            assertEquals(emptyList(), revokt.state.value.warnings, "session-sticky until close()")
        } finally {
            holder.outputStream.close()
            val exited = holder.waitFor(30, TimeUnit.SECONDS)
            if (!exited) holder.destroyForcibly()
            dir.toFile().deleteRecursively()
            assertTrue(exited, "the holder process exits once its input closes")
        }
    }

    @Test
    fun `lastSync and nextSyncAtMillis are set after the first sync, before a sync call completes`() {
        val timer = Delays()
        val clock = FixedClock(1_792_587_631_204)
        val builder =
            bare()
                .remoteSettings(remoteSettings())
                .enforcement(Enforcement.OBSERVE)
                .http(Down)
                .also {
                    it.pollTimer = timer
                    it.clock = clock
                }
        val revokt = builder.open()
        revokt.start()
        val first = revokt.awaitState { it.lastSync != null }
        assertEquals(SyncOutcome.FAILED, first.lastSync?.outcome)
        assertEquals(clock.millis, first.lastSync?.atMillis)
        assertEquals(clock.millis + timer.recorded.first(), first.nextSyncAtMillis)
        assertFalse(first.signedSourceFailing, "one failure, and no verified data to age")
        // A sync() caller reads its own result on state once the call returns.
        val result = revokt.syncBlocking()
        assertEquals(result, revokt.state.value.lastSync)
        assertEquals(clock.millis + timer.recorded.last(), revokt.state.value.nextSyncAtMillis)
    }

    @Test
    fun `a collector sees CLOSED after close, with no warnings, diagnostics or next sync`() {
        val revokt = bare().enforcement(Enforcement.OBSERVE).policy(noneRequired).open()
        // A collector on a thread of its own: whenever it subscribes, it sees CLOSED, the latest state, at the end.
        val closing =
            CompletableFuture.supplyAsync {
                runBlocking { revokt.state.first { it.lifecycle == RevoktLifecycle.CLOSED } }
            }
        revokt.start()
        revokt.close()
        val closed = closing.get(10, TimeUnit.SECONDS)
        assertFalse(closed.ready)
        assertEquals(emptyList(), closed.warnings)
        assertEquals(emptyList(), closed.diagnostics)
        assertNull(closed.nextSyncAtMillis)
        assertEquals(closed, revokt.state.value)
        // A second close() publishes nothing new.
        revokt.close()
        assertEquals(closed, revokt.state.value)
    }
}

/**
 * The second process of [RevoktStateTest]: starts a `Revokt` on the directory `args[0]`, prints [STARTED] once it holds
 * the store's lock, and closes it when its standard input closes.
 */
object StoreHolder {
    @JvmStatic
    fun main(args: Array<String>) {
        val revokt =
            Revokt
                .builder()
                .channel(dev.revokt.CrliteChannel.COMPAT)
                .seed(SeedSource.none())
                .enforcement(Enforcement.OBSERVE)
                .storage(JvmStorage.directory(Path.of(args[0])))
                .build()
        revokt.start()
        check(!revokt.state.value.storageFallback) { "the holder runs in memory" }
        println(STARTED)
        System.out.flush()
        while (System.`in`.read() >= 0) {
            // Hold until the parent closes our standard input.
        }
        revokt.close()
    }

    const val STARTED: String = "started"
}
