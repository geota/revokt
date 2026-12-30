// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.io.InterruptedIOException
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit

/**
 * `AndroidFuturesApi28Test` of test-plan.md "0.3 Android, OkHttp and Ktor rows" [emulator, API 28] ((h)): `startAsync()`
 * completes, then `close()` with a pending `readyFuture()`, a pending `syncAsync()` and a `resetStoredDataAsync()` → every
 * future completes exceptionally, with no `NoSuchMethodError` from a `CompletableFuture` method API 28's libcore lacks
 * (its `CompletableFuture` is Java 8's).
 * It runs on every image of the matrix; API 28 is the one where a Java 9 method would throw.
 */
class AndroidFuturesApi28Test {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(120)

    /** A fetcher whose first fetch waits on [held] once it has counted down [entered]. */
    private class HeldFetch : HttpFetcher {
        val entered = CountDownLatch(1)
        val held = CountDownLatch(1)

        override fun fetch(request: FetchRequest): FetchResponse {
            entered.countDown()
            try {
                held.await(HOLD_SECONDS, TimeUnit.SECONDS)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw InterruptedIOException("interrupted while held").apply { initCause(e) }
            }
            throw InterruptedIOException("released")
        }
    }

    @Test
    fun closeCompletesEveryPendingFutureExceptionally() {
        val fetch = HeldFetch()
        val revokt = deviceBuilder().http(fetch).build()
        try {
            // startAsync() too: it completes on API 28's Java 8 CompletableFuture, with no linkage error.
            revokt.startAsync().get(WAIT_SECONDS, TimeUnit.SECONDS)
            assertTrue(
                "the start task's first sync is in its fetch",
                fetch.entered.await(WAIT_SECONDS, TimeUnit.SECONDS),
            )
            val futures: List<Pair<String, CompletableFuture<*>>> =
                listOf(
                    "readyFuture()" to revokt.readyFuture(),
                    "syncAsync()" to revokt.syncAsync(),
                    "resetStoredDataAsync()" to revokt.resetStoredDataAsync(),
                )
            for ((name, future) in futures) assertFalse("$name is pending", future.isDone)
            revokt.close()
            for ((name, future) in futures) {
                val thrown = runCatching { future.get(WAIT_SECONDS, TimeUnit.SECONDS) }.exceptionOrNull()
                assertTrue("$name: $thrown", thrown is ExecutionException || thrown is CancellationException)
                val causes = generateSequence(thrown?.cause) { it.cause }.toList()
                assertTrue("$name failed with a linkage error: $causes", causes.none { it is LinkageError })
                assertTrue(name, future.isCompletedExceptionally)
            }
        } finally {
            fetch.held.countDown()
            revokt.close()
        }
    }

    private companion object {
        const val WAIT_SECONDS = 30L
        const val HOLD_SECONDS = 60L
    }
}
