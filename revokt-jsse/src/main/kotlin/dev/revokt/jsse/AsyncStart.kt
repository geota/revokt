// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicReference

/**
 * [owner]'s `startAsync()` attempts (spec §4 `startAsync`): at most one in flight, run by [Revokt.start] on a daemon
 * thread `revokt-start-<build sequence>`, and the live start threads, which [Revokt.close] waits for. [Revokt.startAsync]
 * runs `start()`'s caller checks before it calls [request].
 */
@Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `startAsync(): CompletableFuture<Void>`.
internal class AsyncStart(
    private val owner: Revokt,
) {
    /**
     * The in-flight attempt, set by compare-and-set rather than under the factory lock, which `start()` holds for its
     * synchronous part and the main thread must not wait for: one caller wins, every other gets the winner's. Cleared
     * before it completes.
     */
    private val attempt = AtomicReference<CompletableFuture<Void>?>(null)

    /** The live start threads; also the monitor they start under and [awaitThreads] reads them under. */
    private val threads = HashSet<Thread>()

    /** A future of the in-flight attempt, or of a new one on a new start thread (see [Revokt.startAsync]). */
    fun request(): CompletableFuture<Void> {
        if (owner.lifecycleState == RevoktLifecycle.STARTED) return CompletableFuture.completedFuture(null)
        val fresh = CompletableFuture<Void>()
        while (true) {
            attempt.get()?.let { return owner.io.dependent(it) }
            if (attempt.compareAndSet(null, fresh)) break
        }
        // Attached before the thread starts, so a fast start completes a future that already has its dependent.
        val result = owner.io.dependent(fresh)
        synchronized(threads) {
            // Under the monitor close() reads them under once it has flipped to CLOSED: a thread started here is one it
            // waits for.
            if (owner.lifecycleState == RevoktLifecycle.CLOSED) {
                end(fresh, IllegalStateException("closed: start() after close() (spec §5.1)"))
                return result
            }
            val starter = Thread({ run(fresh) }, "revokt-start-${owner.config.sequence}")
            starter.isDaemon = true
            try {
                starter.start()
                threads += starter
            } catch (
                // No thread (OutOfMemoryError, a refusing security manager): the caller's future still completes.
                @Suppress("TooGenericExceptionCaught") t: Throwable,
            ) {
                end(fresh, t)
            }
        }
        return result
    }

    /**
     * Waits, uninterruptibly, for every start thread but this one to end, so none outlives [Revokt.close]; called by
     * [Revokt.close] after its flip, under the monitor [request] starts them under, so no later one starts.
     */
    fun awaitThreads() {
        val current = Thread.currentThread()
        val live = synchronized(threads) { threads.filter { it !== current } }
        for (t in live) {
            var interrupted = false
            while (true) {
                try {
                    t.join()
                    break
                } catch (e: InterruptedException) {
                    interrupted = true
                }
            }
            if (interrupted) current.interrupt()
        }
    }

    /** The start thread's body: `start()`, then [started] ended with its outcome, then the thread unregistered. */
    private fun run(started: CompletableFuture<Void>) {
        try {
            val failure =
                try {
                    owner.start()
                    null
                } catch (
                    // Every throwable to the future: rethrown here it would reach the default uncaught-exception
                    // handler, which on Android ends the process.
                    @Suppress("TooGenericExceptionCaught") t: Throwable,
                ) {
                    t
                }
            end(started, failure)
        } finally {
            synchronized(threads) { threads -= Thread.currentThread() }
        }
    }

    /**
     * Ends [started]: a failure logged once at `WARN`, so a call nobody waits on leaves a trace, while the attempt is
     * still in flight (a logger that calls `startAsync()` joins it rather than starting another); then cleared, so a
     * call after the completion starts afresh as a `start()` after this one would; then completed.
     */
    private fun end(
        started: CompletableFuture<Void>,
        failure: Throwable?,
    ) {
        if (failure != null) owner.runtime.log(LogLevel.WARN, "startAsync: start() threw", failure)
        attempt.compareAndSet(started, null)
        if (failure == null) started.complete(null) else started.completeExceptionally(failure)
    }
}
