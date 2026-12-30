// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.SyncResult
import dev.revokt.engine.runtime.CrliteRuntime
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Future
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * [owner]'s sync schedule and its request plumbing (spec §4 `sync`, §5.1 "The sync schedule", "The due-time gate"):
 * the sync a `sync()` call joins, the next scheduled sync, the loader's start task and the reset's first sync. Every
 * field marked "Guarded by [Revokt.lock]" is read and written under [owner]'s factory lock, and every function takes
 * that lock exactly where [Revokt] took it.
 */
internal class SyncSchedule(
    private val owner: Revokt,
) {
    private val lock: ReentrantLock get() = owner.lock
    private val runtime: CrliteRuntime get() = owner.runtime
    private val config: RevoktConfig get() = owner.config
    private val lifecycle: RevoktLifecycle get() = owner.lifecycleState
    private val loader: ScheduledExecutorService? get() = owner.loader

    /**
     * The sync queued or running on the loader (spec §4 `sync`), the start task's first sync included: a `sync()` that
     * arrives while it is set gets its result and queues no sync of its own. Completed by the loader, or exceptionally by
     * [Revokt.close]; never handed to a caller, who gets a dependent future. It completes with null when the due-time gate
     * skipped it (spec §5.1), which only an automatic sync can be. Guarded by [Revokt.lock].
     */
    private var current: CompletableFuture<SyncResult?>? = null
        set(value) {
            checkGuard("SyncSchedule.current written") { lock.isHeldByCurrentThread }
            field = value
        }

    /**
     * Whether an explicit `sync()` queued or joined [current], which lifts the due-time gate for it (spec §5.1 "The
     * due-time gate"). Guarded by [Revokt.lock].
     */
    private var currentExplicit = false
        set(value) {
            checkGuard("SyncSchedule.currentExplicit written") { lock.isHeldByCurrentThread }
            field = value
        }

    /**
     * The next scheduled sync's timer task, cancelled when a sync reschedules, and its token: a scheduled sync that
     * starts with an older token was superseded by a later sync's reschedule, and runs nothing. Guarded by [Revokt.lock].
     */
    private var scheduled: Future<*>? = null
        set(value) {
            checkGuard("SyncSchedule.scheduled written") { lock.isHeldByCurrentThread }
            field = value
        }
    private var scheduleToken = 0L
        set(value) {
            checkGuard("SyncSchedule.scheduleToken written") { lock.isHeldByCurrentThread }
            field = value
        }

    /**
     * When the scheduled sync runs, on the wall clock ([reschedule]); null when none is scheduled. Read without the lock
     * ([Revokt.publish]); written under [Revokt.lock], and by [Revokt.close] once `CLOSED` ([Revokt.closingThread]).
     */
    @Volatile
    var nextSyncAtMillis: Long? = null
        set(value) {
            checkGuard("SyncSchedule.nextSyncAtMillis written") { lock.isHeldByCurrentThread || owner.closingThread() }
            field = value
        }

    /**
     * The next sync on [executor], at [atMillis] (a wall-clock time the runtime returned; null after a sync step that
     * threw, which retries in 15 min), as a delay clamped to 60 s to 24 h and waited on the loader's monotonic timer
     * ([PollTimer]). Nothing is scheduled after [Revokt.close]: its flip is read here, and a timer it has already shut down
     * refuses the task, which is dropped. A clock that throws here retries in 15 min too; a fatal error from it is
     * rethrown once the next sync is scheduled.
     */
    private fun reschedule(
        executor: ScheduledExecutorService,
        atMillis: Long?,
    ) {
        if (lifecycle == RevoktLifecycle.CLOSED) return
        var fatal: Throwable? = null
        // A consumer clock that throws: retry in 15 min, as after a sync that threw.
        val retry = runtime.delayMillis(runtime.retryAtMillis(0), 0)
        // The wall-clock time of the next sync, for state; null when the clock threw.
        var at: Long? = null
        val delay =
            try {
                val now = nowMillis()
                runtime.delayMillis(atMillis ?: runtime.retryAtMillis(now), now).also { at = saturatedAdd(now, it) }
            } catch (e: VirtualMachineError) {
                fatal = e
                retry
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                runtime.log(LogLevel.ERROR, "the clock was interrupted", e)
                retry
            } catch (
                @Suppress("TooGenericExceptionCaught") t: Throwable,
            ) {
                runtime.log(LogLevel.ERROR, "the clock threw", t)
                retry
            }
        lock.withLock {
            // Read again under the lock that close() flips it under: nothing is scheduled after close() (spec §5.1).
            if (lifecycle != RevoktLifecycle.CLOSED) {
                // One sync scheduled at a time: an explicit sync's reschedule supersedes the one it found.
                val token = ++scheduleToken
                scheduled?.cancel(false)
                scheduled =
                    try {
                        config.pollTimer.schedule(executor, delay) { scheduledSync(executor, token) }.also {
                            nextSyncAtMillis = at
                        }
                    } catch (
                        // close() shut the loader down after the flip was read: nothing runs after close() (spec §5.1).
                        @Suppress("SwallowedException") e: RejectedExecutionException,
                    ) {
                        // Dropped.
                        nextSyncAtMillis = null
                        null
                    }
            }
        }
        fatal?.let { throw it }
    }

    /**
     * The loader's start task (spec §5.1 "one loader task"): the runtime's, publishing [Revokt.state] after its store step,
     * then the next sync scheduled, [Revokt.state] published, [Revokt.start]'s join released ([done]) and the first sync's result
     * delivered to the `sync()` calls that joined it ([first]), in `finally`s, so that a fatal error, rethrown last, never ends the schedule (#147, §6.5) or
     * leaves a caller waiting.
     */
    fun startTask(
        executor: ScheduledExecutorService,
        loadSeed: Boolean,
        done: CountDownLatch,
        first: CompletableFuture<SyncResult?>?,
    ) {
        var end: CrliteRuntime.StartTaskEnd? = null
        var fatal: Throwable? = null
        purgeContextsFromLoader()
        try {
            end = runtime.startTaskWithSync(loadSeed, ::publish, { gateHolds(first) }, ::nowMillis)
            fatal = end.fatal
        } catch (e: VirtualMachineError) {
            fatal = e
        } finally {
            try {
                if (runtime.polls) reschedule(executor, end?.nextAtMillis)
            } finally {
                // start()'s join ends once the task's final state is published, so start() then reads it on state.
                publishThenFinish(first, end?.firstSync, end?.notRun ?: fatal, done::countDown, end?.skipped == true)
            }
        }
        fatal?.let {
            // The loader's task swallows what it throws: this line is the error's only trace.
            runtime.log(LogLevel.ERROR, "the start task threw a fatal error, rethrown", it)
            throw it
        }
    }

    /**
     * A scheduled sync, when its timer fires (spec §5.1 "The sync schedule"): it runs as the sync a `sync()` call has
     * queued, if one has, so the call gets its result ([current]), and runs nothing when a later sync's reschedule
     * superseded it ([token]) or after [Revokt.close].
     */
    private fun scheduledSync(
        executor: ScheduledExecutorService,
        token: Long,
    ) {
        val future =
            lock.withLock {
                if (token != scheduleToken || lifecycle == RevoktLifecycle.CLOSED) return
                current ?: CompletableFuture<SyncResult?>().also {
                    current = it
                    currentExplicit = false
                }
            }
        runSync(executor, future, scheduled = true)
    }

    /**
     * The sync a `sync()` or `syncIfDue()` call queued ([request]); nothing when a sync that started first ran it, or
     * [Revokt.close] completed it.
     */
    private fun queuedSync(
        executor: ScheduledExecutorService,
        future: CompletableFuture<SyncResult?>,
    ) {
        if (lock.withLock { current !== future }) return
        runSync(executor, future, scheduled = false)
    }

    /**
     * Whether the due-time gate's skip of [future] stands (spec §5.1): false when an explicit `sync()` queued or joined
     * it, which lifts the gate; otherwise [future] is detached first, under the lock an explicit call joins under, so a
     * `sync()` from here on queues a sync of its own.
     */
    private fun gateHolds(future: CompletableFuture<SyncResult?>?): Boolean =
        lock.withLock {
            if (future != null && current === future) {
                if (currentExplicit) return false
                current = null
            }
            true
        }

    /**
     * One sync on the loader (spec §5.1, #147), scheduled or explicit, then the next one scheduled from its outcome,
     * [Revokt.state] published and its result delivered to [future], in `finally`s, so that a fatal error, which the runtime
     * returns and this rethrows last, never ends the schedule; the runtime restores an interrupt it absorbed. A clock
     * that throws before the sync is a logged failure, retried in 15 min, and [future] fails with its throwable (no
     * sync ran, so there is no result); a fatal error is logged and rethrown. The due-time gate is read first, at the
     * sync's clock read, and lifted when an explicit `sync()` queued or joined [future] ([gateHolds]): a skip runs
     * nothing and completes [future] with null; a [scheduled] one is rescheduled at the success + `POLL_INTERVAL` plus
     * the jitter, while a `syncIfDue()` one leaves the schedule as it is.
     */
    private fun runSync(
        executor: ScheduledExecutorService,
        future: CompletableFuture<SyncResult?>,
        scheduled: Boolean,
    ) {
        var step: CrliteRuntime.SyncStep? = null
        var failure: Throwable? = null
        var skipUntil: Long? = null
        purgeContextsFromLoader()
        try {
            val now = nowMillis()
            skipUntil = runtime.skipUntilMillis(now) { gateHolds(future) }
            if (skipUntil == null) step = runtime.syncStep(now)
        } catch (e: VirtualMachineError) {
            // The loader's task swallows what it throws: this line is the error's only trace.
            runtime.log(LogLevel.ERROR, "the sync task threw a fatal error, rethrown", e)
            failure = e
        } catch (e: InterruptedException) {
            // A consumer clock's: logged, the interrupt restored, retried in 15 min.
            Thread.currentThread().interrupt()
            runtime.log(LogLevel.ERROR, "the clock was interrupted before the sync", e)
            // Not an InterruptedException: the callers' threads were not interrupted.
            failure = IllegalStateException("the clock was interrupted before the sync", e)
        } catch (
            // A consumer clock that throws: logged and retried in 15 min (the runtime catches the sync's own).
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            runtime.log(LogLevel.ERROR, "the clock threw before the sync", t)
            failure = t
        } finally {
            try {
                when {
                    !runtime.polls -> Unit
                    skipUntil == null -> reschedule(executor, step?.nextAtMillis)
                    scheduled -> reschedule(executor, skipUntil)
                }
            } finally {
                publishThenFinish(future, step?.result, failure, skipped = skipUntil != null)
            }
        }
        (step?.fatal ?: failure as? VirtualMachineError)?.let { throw it }
    }

    /**
     * A sync's end on the loader: [future] detached, so a `sync()` from here on queues a sync of its own, then [Revokt.state]
     * published, then [released] and [finish], in a `finally`: a caller of `sync()`, or of `start()` whose join
     * [released] ends, reads the result on [Revokt.state] once the call returns. Only [Revokt.state] is published when nothing joined
     * ([future] null). A sync the due-time gate [skipped] completes [future] with null.
     */
    private fun publishThenFinish(
        future: CompletableFuture<SyncResult?>?,
        result: SyncResult?,
        error: Throwable?,
        released: () -> Unit = {},
        skipped: Boolean = false,
    ) {
        future?.let(::detach)
        try {
            publish()
        } finally {
            released()
            future?.let { finish(it, result, error, skipped) }
        }
    }

    /**
     * Delivers a sync's [result] to [future], null when the due-time gate [skipped] it, or [error] when no sync ran;
     * first, [future] stops being the sync a `sync()` call joins. On the loader: [future] is internal, and every
     * caller's future is completed on the I/O executor ([IoCompletion.dependent]).
     */
    private fun finish(
        future: CompletableFuture<SyncResult?>,
        result: SyncResult?,
        error: Throwable?,
        skipped: Boolean,
    ) {
        detach(future)
        if (skipped && result == null && error == null) {
            future.complete(null)
        } else if (result != null) {
            future.complete(result)
        } else {
            future.completeExceptionally(error ?: IllegalStateException("the sync did not run; the cause is logged"))
        }
    }

    /** [future] stops being the sync a `sync()` call joins: the sync has ended, and a later call queues its own. */
    private fun detach(future: CompletableFuture<SyncResult?>) {
        lock.withLock { if (current === future) current = null }
    }

    /**
     * The sync a `sync()` call gets (spec §4 `sync`, §5.1): in `STARTED`, the sync queued or running, the start task's
     * first sync included, or else a new one queued on the loader, behind the start task and any in-flight install.
     * An [explicit] call lifts the due-time gate for the sync it queues or joins; `syncIfDue()`'s does not. Throws
     * [IllegalStateException] in `CREATED` and `CLOSED`.
     */
    fun request(explicit: Boolean): CompletableFuture<SyncResult?> =
        lock.withLock {
            when (lifecycle) {
                RevoktLifecycle.CREATED -> error("sync() before start() (spec §4)")
                RevoktLifecycle.CLOSED -> error("closed: sync() after close() (spec §4)")
                RevoktLifecycle.STARTED -> Unit
            }
            current?.also { if (explicit) currentExplicit = true } ?: run {
                val executor = checkNotNull(loader) { "no loader in STARTED" }
                val future = CompletableFuture<SyncResult?>()
                executor.execute { queuedSync(executor, future) }
                current = future
                currentExplicit = explicit
                future
            }
        }

    /**
     * An explicit sync's [request]: never gated, so it ends with a [SyncResult] or the internal future's own exception,
     * passed on unwrapped.
     */
    fun requestExplicit(): CompletableFuture<SyncResult> {
        val future = CompletableFuture<SyncResult>()
        request(explicit = true).whenComplete { result, error ->
            when {
                error != null -> future.completeExceptionally(error)
                result == null -> future.completeExceptionally(IllegalStateException("an explicit sync was gated"))
                else -> future.complete(result)
            }
        }
        return future
    }

    /**
     * The reset's first sync (spec §4 `resetStoredData`: "schedules the first sync before completing"), queued on the loader
     * as the start task's is: an automatic trigger, so the due-time gate reads it (§5.1), and a `sync()` joins it. A sync
     * already queued is that first sync; nothing is queued after [Revokt.close].
     */
    fun queueFirstSync(executor: ScheduledExecutorService) {
        lock.withLock {
            if (lifecycle == RevoktLifecycle.CLOSED || current != null) return
            val future = CompletableFuture<SyncResult?>()
            try {
                executor.execute { queuedSync(executor, future) }
            } catch (
                // close() shut the loader down: nothing runs after close() (spec §5.1).
                @Suppress("SwallowedException") e: RejectedExecutionException,
            ) {
                return
            }
            current = future
            currentExplicit = false
        }
    }

    /**
     * [Revokt.start]'s flip: [first], the start task's first sync, is the sync a `sync()` joins from here on (spec §4
     * `sync`). Under [Revokt.lock].
     */
    fun firstQueuedLocked(first: CompletableFuture<SyncResult?>?) {
        checkGuard("SyncSchedule.firstQueuedLocked") { lock.isHeldByCurrentThread }
        current = first
        currentExplicit = false
    }

    /** [Revokt.close]'s pending sync, under [Revokt.lock]: the sync queued or running, detached. */
    fun takeLocked(): CompletableFuture<SyncResult?>? {
        checkGuard("SyncSchedule.takeLocked") { lock.isHeldByCurrentThread }
        return current.also { current = null }
    }

    private fun nowMillis(): Long = owner.nowMillis()

    private fun publish() = owner.publish()

    private fun purgeContextsFromLoader() = owner.factory.purgeContextsFromLoader()
}

/** [a] + [b] for a non-negative [b], [Long.MAX_VALUE] where it would overflow: a clock far ahead never wraps. */
private fun saturatedAdd(
    a: Long,
    b: Long,
): Long = if (a > Long.MAX_VALUE - b) Long.MAX_VALUE else a + b
