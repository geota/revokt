// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.runtime.CrliteRuntime
import kotlinx.coroutines.asExecutor
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executor
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.RejectedExecutionException

/**
 * Where [owner] completes the futures it hands to callers (spec §4): `startAsync()`'s, `syncAsync()`'s,
 * `resetStoredDataAsync()`'s, `readyFuture()`'s and `refreshAnchors()`'s, each on the configured I/O dispatcher, never on
 * the loader.
 */
internal class IoCompletion(
    private val owner: Revokt,
) {
    private val runtime: CrliteRuntime get() = owner.runtime
    private val loaderThread: Thread? get() = owner.loaderThread

    /** Where `syncAsync()`'s futures are completed (spec §4): the configured I/O dispatcher, never the loader. */
    private val ioExecutor: Executor = owner.config.ioDispatcher.asExecutor()

    /**
     * A fresh future completed from [inner] on the I/O executor (spec §4: `ioExecutor.execute { future.complete(v) }`),
     * so its dependent stages never run on the loader, and a caller's `cancel()` or `complete()` touches only its own.
     */
    fun <T> dependent(inner: CompletableFuture<T>): CompletableFuture<T> {
        val future = CompletableFuture<T>()
        inner.whenComplete { result, error ->
            onIo { if (error == null) future.complete(result) else future.completeExceptionally(error) }
        }
        return future
    }

    /**
     * Runs [task] on the I/O executor, never on the loader (spec §4): an executor that runs it inline on the loader
     * (`Dispatchers.Unconfined`, which `validate()` warns of) hands it to the common pool, and so does one that throws,
     * a refusal or kotlinx's `DispatchException` alike, which is logged. A fatal error from the executor propagates.
     */
    private fun onIo(task: Runnable) {
        val offLoader = Runnable { if (Thread.currentThread() === loaderThread) commonPool(task) else task.run() }
        try {
            ioExecutor.execute(offLoader)
        } catch (e: VirtualMachineError) {
            throw e
        } catch (
            // Any non-fatal throw: the caller's future must still complete, so the task goes to the common pool.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            runtime.log(LogLevel.WARN, "the I/O executor threw on a sync() completion; it runs on the common pool", t)
            commonPool(task)
        }
    }

    /** [task] on the common pool, or, if even that refuses it, on this thread: a caller's future always completes. */
    private fun commonPool(task: Runnable) {
        try {
            ForkJoinPool.commonPool().execute(task)
        } catch (
            @Suppress("SwallowedException") e: RejectedExecutionException,
        ) {
            task.run()
        }
    }
}
