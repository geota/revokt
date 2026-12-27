// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse.fetch

import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * The deadline of one `HttpsURLConnection` fetch, [timeoutMillis] from when its thread first runs, just after its
 * creation (spec §3 `HttpFetcher`: a timed-out fetch does not pile up). The connection's own read timeout restarts with every byte, and an interrupt does not wake a
 * blocked socket read, so a peer that keeps sending would hold the fetch's thread for as long as it likes. At the
 * deadline a daemon thread closes the sockets the fetch opened, then calls [disconnect], which reaches the one socket no
 * factory of ours sees, the plain one of a proxy's CONNECT. It does so again every [REPEAT_MILLIS] until the fetch
 * ends, for a connection made just after the first time.
 *
 * The deadline is no exact cut: a fetch that ends within moments of it may return its result or time out. It cannot cut
 * short a host name lookup, which no socket or connection holds yet.
 *
 * The thread is the fetch's own: it ends when [close] is called, and a close that blocks delays no other fetch.
 */
internal class FetchDeadline(
    private val timeoutMillis: Long,
    private val disconnect: () -> Unit,
) : AutoCloseable {
    private val done = CountDownLatch(1)
    private val sockets = CopyOnWriteArrayList<Socket>()

    /** Set before anything is closed, so a read that a close ended always finds it set. */
    @Volatile private var expired = false

    init {
        Thread(::watch, THREAD_NAME).apply { isDaemon = true }.start()
    }

    /** Has [socket] closed at the deadline; past it, closes it now and throws. */
    fun track(socket: Socket) {
        sockets.add(socket)
        if (expired) {
            quietly(socket::close)
            throw timedOut(null)
        }
    }

    /**
     * [fetch]'s result, or `SocketTimeoutException` when the deadline passed before it returned: whatever [fetch] threw
     * is then the close's doing, and what it returned may be a body the close cut short.
     */
    @Suppress("TooGenericExceptionCaught") // Closing a connection in use can surface as any exception, NPE included.
    fun <T> bound(fetch: () -> T): T {
        val result =
            try {
                fetch()
            } catch (e: Exception) {
                throw if (expired) timedOut(e) else e
            }
        if (expired) throw timedOut(null)
        return result
    }

    /** Ends the deadline's thread; the fetch is over. */
    override fun close() {
        done.countDown()
    }

    private fun watch() {
        if (done.await(timeoutMillis, TimeUnit.MILLISECONDS)) return
        expired = true
        do {
            for (socket in sockets) quietly(socket::close)
            quietly(disconnect)
        } while (!done.await(REPEAT_MILLIS, TimeUnit.MILLISECONDS))
    }

    private fun timedOut(cause: Exception?): SocketTimeoutException =
        SocketTimeoutException("fetch timed out after $timeoutMillis ms").apply { cause?.let(::initCause) }

    /** Runs [close], whose failure changes nothing: the next round tries again, and an escape would crash an app. */
    @Suppress("TooGenericExceptionCaught", "SwallowedException")
    private fun quietly(close: () -> Unit) {
        try {
            close()
        } catch (e: Exception) {
            // Nothing to undo.
        }
    }

    private companion object {
        const val THREAD_NAME = "revokt-fetch-deadline"
        const val REPEAT_MILLIS = 1_000L
    }
}
