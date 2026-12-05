// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.content.Context
import android.os.Looper
import androidx.test.platform.app.InstrumentationRegistry
import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.RevoktLifecycle
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.LooperMode
import java.io.InputStream
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * `Revokt.startAsync()` on the Android main thread (spec §4 `startAsync`, android.md "Starting off the main thread"), the
 * `RevoktStartAsyncMainThreadTest` row of test-plan.md "0.3 Android, OkHttp and Ktor rows" [Robolectric]: called on the
 * main thread it returns while `start()` is still held, `start()` runs on a `revokt-start-<n>` thread, and the future
 * then completes `STARTED`. The instrumented row under `StrictMode.detectDiskReads()` is `AndroidWiringStrictModeTest`'s.
 *
 * The main looper runs on its own thread, as on a device (`INSTRUMENTATION_TEST`), since the JUnit 4 `Timeout` rule
 * runs each test on a thread of its own (B61).
 */
@RunWith(RobolectricTestRunner::class)
@LooperMode(LooperMode.Mode.INSTRUMENTATION_TEST)
class RevoktStartAsyncMainThreadTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(60)

    private val context: Context = RuntimeEnvironment.getApplication()
    private val opened = ArrayList<Revokt>()

    @After
    fun closeAll() {
        opened.forEach { it.close() }
    }

    private fun <T> onMain(block: () -> T): T {
        val result = AtomicReference<T>()
        InstrumentationRegistry.getInstrumentation().runOnMainSync { result.set(block()) }
        return result.get()
    }

    @Test
    fun `startAsync on the main thread returns at once and starts the instance on a revokt-start thread`() {
        val held = CountDownLatch(1)
        val reading = CountDownLatch(1)
        val starter = AtomicReference<Thread>()
        // The seed's header read is start()'s step 4, on start()'s own thread: held there until the main thread returned.
        val seed =
            SeedSource.of {
                starter.compareAndSet(null, Thread.currentThread())
                reading.countDown()
                held.await()
                null as InputStream?
            }
        val revokt =
            Revokt
                .builder()
                .channel(CrliteChannel.COMPAT)
                .seed(seed)
                .storage(AndroidStorage.noBackup(context, "start-async"))
                .enforcement(Enforcement.OBSERVE)
                .build()
                .also { opened += it }
        val main = onMain { Thread.currentThread() }
        assertTrue(main === Looper.getMainLooper().thread)
        val future: CompletableFuture<Unit> = onMain { revokt.startAsync() }
        assertTrue("start() reached its seed step", reading.await(30, TimeUnit.SECONDS))
        assertFalse("the main thread returned while start() is held", future.isDone)
        assertEquals(RevoktLifecycle.CREATED, revokt.state.value.lifecycle)
        held.countDown()
        future.get(30, TimeUnit.SECONDS)
        assertEquals(RevoktLifecycle.STARTED, revokt.state.value.lifecycle)
        val thread = checkNotNull(starter.get())
        assertNotSame(main, thread)
        assertTrue(thread.name, thread.name.startsWith("revokt-start-"))
    }
}
