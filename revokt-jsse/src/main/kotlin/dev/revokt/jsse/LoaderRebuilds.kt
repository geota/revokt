// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.engine.runtime.AnchorRefresh
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.runtime.TestDataEngine
import dev.revokt.engine.runtime.publishTestGeneration
import dev.revokt.engine.runtime.testDataEngine
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.IndexedSnapshot
import java.lang.ref.WeakReference
import java.util.IdentityHashMap
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * [owner]'s loader tasks that are not syncs or resets (spec §5.1 "Anchor snapshot", trust-managers.md "Anchor refresh", spec
 * testing.md): the `refreshAnchors()` rebuilds, launched, deferred and run on the loader, and the test-data publishes,
 * tracked in one set that [Revokt.close] fails once the loader's stop has dropped them. A handshake thread launches a
 * rebuild, so the launch never takes the factory lock; the test-data hook takes it exactly where [Revokt] took it.
 */
internal class LoaderRebuilds(
    private val owner: Revokt,
) {
    private val lock: ReentrantLock get() = owner.lock
    private val runtime: CrliteRuntime get() = owner.runtime
    private val config: RevoktConfig get() = owner.config
    private val lifecycle: RevoktLifecycle get() = owner.lifecycleState
    private val loader: ScheduledExecutorService? get() = owner.loader
    private val loaderThread: Thread? get() = owner.loaderThread

    /**
     * The `refreshAnchors()` rebuilds and the test-data publishes ([publishTestGeneration]) queued or running on the
     * loader ([launchRefresh]), so [Revokt.close] fails the ones the loader's stop dropped. Each holds no trust manager: a
     * queued rebuild never keeps one live.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    private val refreshes: MutableSet<CompletableFuture<Void>> = ConcurrentHashMap.newKeySet()

    /**
     * `manager.refreshAnchors()` (spec §4): in `STARTED`, a new rebuild or [manager]'s one deferred rebuild
     * ([AnchorRefresh.request]), as a future completed on the I/O executor. Throws [IllegalStateException] in `CREATED`
     * and `CLOSED`.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    fun refreshAnchors(manager: RevoktTrustManager): CompletableFuture<Void> {
        when (lifecycle) {
            RevoktLifecycle.CREATED -> error("refreshAnchors() before start() (spec §4)")
            RevoktLifecycle.CLOSED -> error("closed: refreshAnchors() after close() (spec §5.1)")
            RevoktLifecycle.STARTED -> Unit
        }
        return dependent(manager.refresh.request())
    }

    /**
     * Queues one anchor-snapshot rebuild on the loader (spec §5.1 "Anchor snapshot"), holding the trust manager only
     * through [manager], a [WeakReference] (trust-managers.md), so neither the task nor [future] keeps it live. Throws
     * [IllegalStateException] when no loader takes it: before `start()` or once [Revokt.close] stopped it.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    fun launchRefresh(
        manager: WeakReference<RevoktTrustManager>,
        refresh: AnchorRefresh,
        future: CompletableFuture<Void>,
    ) {
        val executor = loader ?: error("closed: no loader to rebuild the anchor snapshot on (spec §5.1)")
        // Before the task is queued, so close(), which sweeps this set after the loader stopped, sees every task the
        // stop dropped; a task queued after the stop is refused below.
        refreshes += future
        try {
            executor.execute { refreshTask(manager, refresh, future) }
        } catch (e: RejectedExecutionException) {
            refreshes -= future
            throw IllegalStateException("closed: the loader is stopped (spec §5.1)", e)
        }
    }

    /**
     * Registers a deferred `refreshAnchors()` rebuild's [future] the moment it is created (trust-managers.md "Anchor refresh"),
     * so [Revokt.close] fails it with `IllegalStateException("closed")` whatever it is waiting for: its timer, or a rebuild in
     * flight that the loader's stop may drop. Throws [IllegalStateException] once [Revokt.close] has cleared the loader.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    fun trackRefresh(future: CompletableFuture<Void>) {
        // Added first, then the loader read: close() clears the loader before it sweeps this set, so a future added
        // after the sweep finds no loader here and is refused.
        refreshes += future
        if (loader == null) {
            refreshes -= future
            error("closed: no loader to rebuild the anchor snapshot on (spec §5.1)")
        }
        future.whenComplete { _, _ -> refreshes -= future }
    }

    /**
     * Sets a deferred rebuild's timer (trust-managers.md "Anchor refresh"): [task] runs on the loader's timer after
     * [delayMillis]; the loader's stop drops it, and [Revokt.close] fails the future [trackRefresh] registered. Throws
     * [IllegalStateException] when no loader takes it.
     */
    fun deferRefresh(
        delayMillis: Long,
        task: Runnable,
    ) {
        val executor = loader ?: error("closed: no loader to rebuild the anchor snapshot on (spec §5.1)")
        try {
            config.refreshTimer.schedule(executor, delayMillis, task)
        } catch (e: RejectedExecutionException) {
            throw IllegalStateException("closed: the loader is stopped (spec §5.1)", e)
        }
    }

    /**
     * One rebuild on the loader (spec §5.1 "Anchor snapshot"): the trust manager [get][WeakReference.get] from its
     * reference, its delegate's anchors read and indexed with the factory lock not held, then the new snapshot published
     * as one reference, on the instance and, for [Revokt.trustManager], for [Revokt.evaluator] too, unless its `sha256` and
     * its `preloadGenerationId` equal the current one's: then the current snapshot and its id stay. The index holds the
     * published preload set (spec §7.4 "The preload set"). A failed build keeps the
     * current snapshot, is logged at `WARN` and counted on the instance's status. A build that ends once [Revokt.close] has
     * flipped the lifecycle publishes nothing; one that read `STARTED` just before the flip may still publish, which
     * nothing reads: handshakes in `CLOSED` stop at flow step 1, and [Revokt.close] clears [Revokt.indexed] only after the loader
     * stopped. The [Revokt.sslContext] memo's queue is drained first, as on every loader task.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    private fun refreshTask(
        manager: WeakReference<RevoktTrustManager>,
        refresh: AnchorRefresh,
        future: CompletableFuture<Void>,
    ) {
        checkGuard("LoaderRebuilds.refreshTask") { owner.onLoader() }
        val tm = manager.get()
        // How the rebuild ends, settled in the finally on every exit path: "closed" unless a step below says otherwise.
        var outcome: Throwable? = IllegalStateException("closed")
        var failedAtMillis: Long? = null
        try {
            if (tm == null) {
                outcome = IllegalStateException("the trust manager was collected")
                return
            }
            purgeContextsFromLoader()
            val built =
                try {
                    if (lifecycle != RevoktLifecycle.STARTED) {
                        null
                    } else {
                        // The published preload set kept (spec §7.4): rebuilds and republications share the loader.
                        AnchorSnapshots.build(
                            config.platformTrust,
                            tm.platformDelegate,
                            nowMillis(),
                            owner.preloads.published,
                        )
                    }
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (
                    // AnchorSnapshots.build throws IllegalStateException for every non-fatal failure; anything else
                    // (a fault of revokt's own) keeps the snapshot all the same.
                    @Suppress("TooGenericExceptionCaught") t: Throwable,
                ) {
                    // A build that close() interrupted is not a failure: it ends "closed".
                    if (lifecycle == RevoktLifecycle.STARTED) {
                        runtime.log(
                            LogLevel.WARN,
                            "anchor snapshot rebuild failed; the snapshot is kept (spec §5.1)",
                            t,
                        )
                        outcome = t
                        failedAtMillis = nowMillis()
                    }
                    return
                }
            // Refresh is disabled after close() (spec §5.1): close() stops this loader before it clears anything.
            if (built == null || lifecycle != RevoktLifecycle.STARTED) return
            // The same anchor set and preload set: the current snapshot and id stay (spec §7.4 "The preload set").
            val current = tm.anchors?.snapshot
            if (current?.sha256?.contentEquals(built.snapshot.sha256) != true ||
                current.preloadGenerationId != built.snapshot.preloadGenerationId
            ) {
                // One reference each: a handshake reads either the old snapshot and index or the new ones, never a mix.
                tm.anchors = built
                if (tm === owner.factory.defaultTrustManager) owner.indexed = built
            }
            outcome = null
        } catch (
            // A fault of revokt's own (the memo purge included): the future still ends, with it.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            outcome = t
            throw t
        } finally {
            refreshes -= future
            // Through refresh, never tm: a collected trust manager's deferred rebuild fails with this one.
            if (tm == null) {
                refresh.abandon(future, checkNotNull(outcome))
            } else {
                refresh.finish(future, outcome, failedAtMillis)
            }
        }
    }

    /**
     * [Revokt.publishTestGeneration]'s checks, its task queued on the loader and the wait for it (spec testing.md); see
     * it for the contract.
     */
    @Suppress("ForbiddenVoid") // The loader task's future: CompletableFuture<Void>, as a rebuild's.
    fun publishTestGeneration(install: (TestDataEngine) -> String) {
        runtime.testDataEngine(config.engineFormats)
        check(Thread.currentThread() !== loaderThread) {
            "publishTestGeneration() on the revokt loader thread, which it would wait for (spec testing.md)"
        }
        val future = CompletableFuture<Void>()
        lock.withLock {
            when (lifecycle) {
                RevoktLifecycle.CREATED -> error("test data before start() (spec testing.md)")
                RevoktLifecycle.CLOSED -> error("closed: test data after close() (spec testing.md)")
                RevoktLifecycle.STARTED -> Unit
            }
            val executor = checkNotNull(loader) { "no loader in STARTED" }
            // As a rebuild's: close() fails it once the loader's stop has dropped it.
            refreshes += future
            future.whenComplete { _, _ -> refreshes -= future }
            try {
                executor.execute { testGenerationTask(install, future) }
            } catch (e: RejectedExecutionException) {
                refreshes -= future
                throw IllegalStateException("closed: the loader is stopped (spec §5.1)", e)
            }
        }
        try {
            future.get()
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        }
    }

    /**
     * [publishTestGeneration]'s task on the loader: the memo's queue drained, as on every loader task, then the engine's
     * data replaced and its generation published at one clock reading, then [Revokt.state]; [future] completes either way, a
     * fatal error rethrown after it.
     */
    @Suppress("ForbiddenVoid", "TooGenericExceptionCaught") // Any throwable goes to the caller through [future].
    private fun testGenerationTask(
        install: (TestDataEngine) -> String,
        future: CompletableFuture<Void>,
    ) {
        try {
            purgeContextsFromLoader()
            runtime.publishTestGeneration(config.engineFormats, nowMillis(), install)
            publish()
            future.complete(null)
        } catch (e: VirtualMachineError) {
            future.completeExceptionally(e)
            throw e
        } catch (t: Throwable) {
            future.completeExceptionally(t)
        }
    }

    /**
     * The preload set's republication (spec §7.4 "The preload set"), on the loader, in `STARTED`: the set the generation
     * reference serves published ([dev.revokt.engine.runtime.PreloadPublication.refresh]), then every live trust manager's
     * index and [Revokt.evaluator]'s that does not hold it republished under a new `AnchorSnapshot.id`, its anchors as
     * they are, one reference each, so a handshake reads the old index or the new one. An index that two of them share
     * (the default delegate's and the evaluator's) is republished once and stays shared. The trust managers are read
     * from the registry's published list, without the factory lock: one created meanwhile, which registers before it
     * reads the published set, queues a republication when it holds another ([queueRepublish]). A throw is logged at
     * `ERROR`, the indexes left as they were, and a fatal error rethrown.
     */
    fun republishPreload() {
        checkGuard("LoaderRebuilds.republishPreload") { owner.onLoader() }
        if (lifecycle != RevoktLifecycle.STARTED) return
        try {
            val preloads = owner.preloads
            preloads.refresh()
            val republished = IdentityHashMap<IndexedSnapshot, IndexedSnapshot>()
            val next = { current: IndexedSnapshot -> republished.getOrPut(current) { preloads.republish(current) } }
            for (tm in owner.registry.livePublished()) tm.anchors?.let { tm.anchors = next(it) }
            owner.indexed?.let { owner.indexed = next(it) }
        } catch (e: VirtualMachineError) {
            throw e
        } catch (
            // A fault of revokt's own: the indexes keep the set they hold, and the next loader step tries again.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            runtime.log(LogLevel.ERROR, "republishing the preload set threw; the indexes are kept (spec §7.4)", t)
        }
    }

    /**
     * Queues one [republishPreload] on the loader: after [Revokt.start]'s flip, and for a trust manager created in
     * `STARTED` whose index does not hold the published set. Nothing when no loader takes it (closed).
     */
    fun queueRepublish() {
        val executor = loader ?: return
        try {
            executor.execute {
                purgeContextsFromLoader()
                republishPreload()
            }
        } catch (
            // The loader stopped: close() is under way, and nothing is read after it.
            @Suppress("SwallowedException") e: RejectedExecutionException,
        ) {
            return
        }
    }

    /** [Revokt.close]'s sweep, once the loader has stopped: the rebuilds and publishes its stop dropped never run. */
    fun failAll() {
        refreshes.forEach { it.completeExceptionally(IllegalStateException("closed")) }
        refreshes.clear()
    }

    private fun nowMillis(): Long = owner.nowMillis()

    private fun publish() = owner.publish()

    private fun purgeContextsFromLoader() = owner.factory.purgeContextsFromLoader()

    private fun <T> dependent(inner: CompletableFuture<T>): CompletableFuture<T> = owner.io.dependent(inner)
}
