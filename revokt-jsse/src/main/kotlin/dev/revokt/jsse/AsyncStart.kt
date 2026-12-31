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

    /**
     * The live start threads; also the monitor they start under and [awaitThreads] reads them under. A start thread
     * takes it to end, so nothing that can run consumer code (a log, a future's completion, a thread's construction)
     * runs under it: a `close()` from there would wait for a thread that waits for the monitor.
     */
    private val threads = HashSet<Thread>()

    /** The failure this thread is logging ([end]), which a call from the logger gets instead of an attempt. */
    private val logging = ThreadLocal<Throwable?>()

    /**
     * A future of the in-flight attempt, or of a new one on a new start thread (see [Revokt.startAsync]). Once `CLOSED`
     * it fails, an attempt [Revokt.close] is still waiting for included, which itself may yet end normally; that failure
     * starts no attempt and is not logged. A logger that calls back in from [end] gets the failure it is logging, so it
     * never recurses.
     */
    fun request(): CompletableFuture<Void> {
        if (owner.lifecycleState == RevoktLifecycle.STARTED) return CompletableFuture.completedFuture(null)
        logging.get()?.let { return failed(it) }
        val fresh = CompletableFuture<Void>()
        while (true) {
            attempt.get()?.let { inFlight ->
                if (owner.lifecycleState == RevoktLifecycle.CLOSED) return failed(closed())
                return owner.io.dependent(inFlight)
            }
            if (attempt.compareAndSet(null, fresh)) break
        }
        // Attached before the thread starts, so a fast start completes a future that already has its dependent.
        val result = owner.io.dependent(fresh)
        startThread(fresh)?.let { end(fresh, it) }
        return result
    }

    /** Starts [fresh]'s thread; returns why none started, null when one did. */
    private fun startThread(fresh: CompletableFuture<Void>): Throwable? {
        if (owner.lifecycleState == RevoktLifecycle.CLOSED) return closed()
        return try {
            val starter = Thread({ run(fresh) }, "revokt-start-${owner.config.sequence}")
            starter.isDaemon = true
            synchronized(threads) {
                // Under the monitor close() reads them under once it has flipped to CLOSED: a thread started here is one
                // it waits for.
                if (owner.lifecycleState == RevoktLifecycle.CLOSED) {
                    closed()
                } else {
                    starter.start()
                    threads += starter
                    null
                }
            }
        } catch (
            // No thread (OutOfMemoryError, a refusing security manager, an InheritableThreadLocal of the caller's whose
            // childValue throws in the constructor): the caller's future still completes.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            t
        }
    }

    /** A caller's future of [failure], with no attempt. */
    private fun failed(failure: Throwable): CompletableFuture<Void> =
        owner.io.dependent(CompletableFuture<Void>().also { it.completeExceptionally(failure) })

    private fun closed() = IllegalStateException("closed: start() after close() (spec §5.1)")

    /** Whether the calling thread is a live start thread: consumer code on it (a collector, a logger) called back in. */
    fun onStartThread(): Boolean = synchronized(threads) { Thread.currentThread() in threads }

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
     * Ends [started]: cleared, so a call after the completion starts afresh as a `start()` after this one would; then
     * completed; then a failure logged once at `WARN`, so a call nobody waits on leaves a trace. Logged last: a logger
     * that throws a fatal error leaves no attempt that nothing ends. Never under [threads].
     */
    private fun end(
        started: CompletableFuture<Void>,
        failure: Throwable?,
    ) {
        attempt.compareAndSet(started, null)
        if (failure == null) {
            started.complete(null)
            return
        }
        started.completeExceptionally(failure)
        logging.set(failure)
        try {
            owner.runtime.log(LogLevel.WARN, "startAsync: start() threw", failure)
        } finally {
            logging.remove()
        }
    }
}
