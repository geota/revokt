// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse.fetch

import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** [FetchDeadline]'s own rules (spec §4 `http`), the ones a loopback peer cannot time. */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class FetchDeadlineTest {
    @Test
    fun `a socket made after the deadline is closed and refused`() {
        val passed = CountDownLatch(1)
        FetchDeadline(1) { passed.countDown() }.use { deadline ->
            assertTrue(passed.await(10, TimeUnit.SECONDS))
            val late = Socket()
            assertFailsWith<SocketTimeoutException> { deadline.track(late) }
            assertTrue(late.isClosed)
        }
    }

    @Test
    fun `the connection is closed again until the fetch ends, whatever a close throws`() {
        // A CONNECT's plain socket, made just after the deadline's first round, is only reached by a later one.
        val rounds = CountDownLatch(2)
        FetchDeadline(1) {
            rounds.countDown()
            error("a close that fails")
        }.use { assertTrue(rounds.await(10, TimeUnit.SECONDS)) }
    }

    @Test
    fun `before the deadline a result and a failure pass through, and nothing is closed`() {
        val socket = Socket()
        val failure = IOException("the fetch's own")
        FetchDeadline(600_000) { throw AssertionError("disconnected") }.use { deadline ->
            deadline.track(socket)
            assertEquals("body", deadline.bound { "body" })
            assertSame(failure, assertFailsWith<IOException> { deadline.bound { throw failure } })
        }
        assertFalse(socket.isClosed)
    }

    @Test
    fun `past the deadline a result is refused and a failure is the timeout's cause`() {
        val passed = CountDownLatch(1)
        FetchDeadline(1) { passed.countDown() }.use { deadline ->
            assertTrue(passed.await(10, TimeUnit.SECONDS))
            assertFailsWith<SocketTimeoutException> { deadline.bound { "a body cut short" } }
            val failure = NullPointerException("a connection closed in use")
            val thrown = assertFailsWith<SocketTimeoutException> { deadline.bound { throw failure } }
            assertSame(failure, thrown.cause)
        }
    }
}
