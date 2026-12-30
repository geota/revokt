// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.runtime.ResetEnd
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * [owner]'s reset path (spec §4 `resetStoredData`): the reset a `resetStoredData()` call joins, and its task on the loader.
 * [currentReset] is read and written under [owner]'s factory lock, and every function takes that lock exactly where
 * [Revokt] took it.
 */
internal class StoredDataReset(
    private val owner: Revokt,
) {
    private val lock: ReentrantLock get() = owner.lock
    private val runtime: CrliteRuntime get() = owner.runtime
    private val lifecycle: RevoktLifecycle get() = owner.lifecycleState
    private val loader: ScheduledExecutorService? get() = owner.loader

    /**
     * The reset queued or running on the loader (spec §4 `resetStoredData`): a `resetStoredData()` that arrives while it is set gets
     * its end. Completed by the loader, or exceptionally by [Revokt.close]; never handed to a caller. Guarded by [Revokt.lock].
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStoredDataAsync(): CompletableFuture<Void>`.
    private var currentReset: CompletableFuture<Void>? = null
        set(value) {
            checkGuard("StoredDataReset.currentReset written") { lock.isHeldByCurrentThread }
            field = value
        }

    /**
     * The reset a `resetStoredData()` call gets (spec §4): in `STARTED`, the reset queued or running, or else a new one queued
     * on the loader, behind the start task and any in-flight install. Throws [IllegalStateException] in `CREATED` and
     * `CLOSED`.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStoredDataAsync(): CompletableFuture<Void>`.
    fun requestReset(): CompletableFuture<Void> =
        lock.withLock {
            when (lifecycle) {
                RevoktLifecycle.CREATED -> error("resetStoredData() before start() (spec §4)")
                RevoktLifecycle.CLOSED -> error("closed: resetStoredData() after close() (spec §4)")
                RevoktLifecycle.STARTED -> Unit
            }
            currentReset ?: run {
                val executor = checkNotNull(loader) { "no loader in STARTED" }
                val future = CompletableFuture<Void>()
                executor.execute { resetTask(executor, future) }
                currentReset = future
                future
            }
        }

    /**
     * One reset on the loader (spec §4 `resetStoredData`): the runtime's ([CrliteRuntime.reset]), then, with a fetching
     * source, the first sync queued ([SyncSchedule.queueFirstSync]), [Revokt.state] published and [future] completed, in `finally`s, so a
     * fatal error, rethrown last, never leaves a caller waiting. Another `resetStoredData()` from the moment [future] is
     * detached queues a reset of its own.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStoredDataAsync(): CompletableFuture<Void>`.
    private fun resetTask(
        executor: ScheduledExecutorService,
        future: CompletableFuture<Void>,
    ) {
        var end: ResetEnd? = null
        var fatal: Throwable? = null
        purgeContextsFromLoader()
        try {
            end = runtime.reset(::nowMillis)
            fatal = end.fatal
        } catch (e: VirtualMachineError) {
            fatal = e
        } finally {
            try {
                if (runtime.polls) queueFirstSync(executor)
            } finally {
                finishReset(future, end, fatal)
            }
        }
        fatal?.let {
            // The loader's task swallows what it throws: this line is the error's only trace.
            runtime.log(LogLevel.ERROR, "the reset task threw a fatal error, rethrown", it)
            throw it
        }
    }

    /**
     * A reset's end on the loader: [future] detached, so a `resetStoredData()` from here on queues a reset of its own, then
     * [Revokt.state] published, then [future] completed, in a `finally`: normally when the runtime reset ([end] with no
     * failure), else with the failure, or the [fatal] error, or an `IllegalStateException` when the reset never ended.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStoredDataAsync(): CompletableFuture<Void>`.
    private fun finishReset(
        future: CompletableFuture<Void>,
        end: ResetEnd?,
        fatal: Throwable?,
    ) {
        lock.withLock { if (currentReset === future) currentReset = null }
        try {
            publish()
        } finally {
            val failure = end?.failure ?: fatal
            when {
                end != null && end.failure == null -> {
                    future.complete(null)
                }

                failure != null -> {
                    future.completeExceptionally(failure)
                }

                else -> {
                    future.completeExceptionally(
                        IllegalStateException("the reset did not end; the cause is logged"),
                    )
                }
            }
        }
    }

    /** [Revokt.close]'s pending reset, under [Revokt.lock]: the reset queued or running, detached. */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStoredDataAsync(): CompletableFuture<Void>`.
    fun takeLocked(): CompletableFuture<Void>? {
        checkGuard("StoredDataReset.takeLocked") { lock.isHeldByCurrentThread }
        return currentReset.also { currentReset = null }
    }

    private fun nowMillis(): Long = owner.nowMillis()

    private fun publish() = owner.publish()

    private fun purgeContextsFromLoader() = owner.factory.purgeContextsFromLoader()

    private fun queueFirstSync(executor: ScheduledExecutorService) = owner.schedule.queueFirstSync(executor)
}
