// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.walker.IndexedSnapshot
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Timeout
import java.lang.reflect.InvocationTargetException
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.concurrent.withLock
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The facade's lock and thread guards (#462, [LockChecks]), one row per guard kind: a `…Locked` function called
 * without [Revokt.lock]; a field written under [Revokt.lock] only, and one [Revokt.close] also writes once `CLOSED`; a
 * field the loader also writes, checked by the loader thread's identity, not its name; and a field under the setters'
 * monitor. Each row calls the guarded path off its guard, expects the throw and the recorded failure, then on it.
 * The rest of the suite runs with the guards on too, which proves every real call site holds its guard.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class LockChecksTest {
    private lateinit var revokt: Revokt

    @BeforeTest
    fun open() {
        assumeTrue(LockChecks.enabled, "the guards are off (-Drevokt.lockChecks=false)")
        revokt = bare().enforcement(Enforcement.OBSERVE).revocationEngine(StubEngine()).build()
        revokt.start()
    }

    @AfterTest
    fun closeIt() {
        if (::revokt.isInitialized) revokt.close()
    }

    /** Runs [block], which must fail its guard: the throw names [what], and it is the failure [LockChecks] recorded. */
    private fun assertGuardFails(
        what: String,
        block: () -> Unit,
    ) {
        val thrown =
            try {
                block()
                null
            } catch (e: IllegalStateException) {
                e
            } catch (e: InvocationTargetException) {
                e.cause as? IllegalStateException ?: throw e
            }
        assertNotNull(thrown, "$what passed its guard")
        assertTrue(thrown.message.orEmpty().startsWith(what), "${thrown.message}")
        assertTrue(thrown.message.orEmpty().endsWith("(#462)"), "${thrown.message}")
        assertSame(thrown, LockChecks.takeFailure(), "the failure is recorded for the extension")
    }

    /** Runs [block] on a new thread named [name] and rethrows what it threw. */
    private fun onThread(
        name: String,
        block: () -> Unit,
    ) {
        val failure = AtomicReference<Throwable?>()
        thread(name = name) {
            try {
                block()
            } catch (
                @Suppress("TooGenericExceptionCaught") t: Throwable,
            ) {
                failure.set(t)
            }
        }.join()
        failure.get()?.let { throw it }
    }

    /** Runs [block] on [revokt]'s loader thread and rethrows what it threw. */
    private fun onLoader(block: () -> Unit) {
        try {
            checkNotNull(revokt.loader).submit(block).get()
        } catch (e: java.util.concurrent.ExecutionException) {
            throw e.cause ?: e
        }
    }

    @Test
    fun `each Locked function throws without the factory lock and runs under it`() {
        val factory = revokt.factory
        val delegate = revokt.config.defaultDelegate
        val resets = StoredDataReset(revokt)
        val takePending = Revokt::class.java.getDeclaredMethod("takePendingLocked").apply { isAccessible = true }
        assertTrue(!revokt.lock.isHeldByCurrentThread)
        assertGuardFails("TrustManagerFactory.purgeLocked") { factory.purgeLocked() }
        assertGuardFails("TrustManagerFactory.trustManagerLocked") { factory.trustManagerLocked(delegate) }
        assertGuardFails("TrustManagerFactory.snapshotsLocked") { factory.snapshotsLocked(LinkedHashMap(), null) }
        assertGuardFails("SyncSchedule.firstQueuedLocked") { revokt.schedule.firstQueuedLocked(null) }
        assertGuardFails("SyncSchedule.takeLocked") { revokt.schedule.takeLocked() }
        assertGuardFails("StoredDataReset.takeLocked") { resets.takeLocked() }
        assertGuardFails("Revokt.takePendingLocked") { takePending.invoke(revokt) }
        revokt.lock.withLock {
            factory.purgeLocked()
            assertSame(revokt.trustManager, factory.trustManagerLocked(delegate))
            factory.snapshotsLocked(LinkedHashMap(), null)
            assertNull(resets.takeLocked())
        }
        // The schedule's and close()'s takes run on an instance in CREATED: on the live one they would detach the
        // start task's first sync, which then never completes.
        val created = bare().enforcement(Enforcement.OBSERVE).revocationEngine(StubEngine()).build()
        try {
            created.lock.withLock {
                created.schedule.firstQueuedLocked(null)
                assertNull(created.schedule.takeLocked())
                assertTrue((takePending.invoke(created) as List<*>).isEmpty())
            }
        } finally {
            created.close()
        }
        assertNull(LockChecks.takeFailure())
    }

    @Test
    fun `a field written under the lock throws off it, and close writes nextSyncAtMillis once CLOSED`() {
        assertGuardFails("SyncSchedule.nextSyncAtMillis written") { revokt.schedule.nextSyncAtMillis = 1L }
        // The loader thread is no exception for it: its writer, reschedule, holds the lock there.
        assertGuardFails("SyncSchedule.nextSyncAtMillis written") { onLoader { revokt.schedule.nextSyncAtMillis = 1L } }
        revokt.lock.withLock { revokt.schedule.nextSyncAtMillis = null }
        revokt.close()
        // This thread ran close(): past the flip it may write; any other thread may not.
        revokt.schedule.nextSyncAtMillis = null
        assertGuardFails("SyncSchedule.nextSyncAtMillis written") {
            onThread("not-the-closer") { revokt.schedule.nextSyncAtMillis = null }
        }
        assertNull(LockChecks.takeFailure())
    }

    @Test
    fun `a field the loader writes passes on the loader thread and throws on one that only shares its name`() {
        val index: IndexedSnapshot? = revokt.indexed
        val manager = revokt.trustManager
        val anchors = manager.anchors
        val loaderName = checkNotNull(revokt.loaderThread).name
        assertTrue(loaderName.startsWith("revokt-loader-"), loaderName)
        assertGuardFails("Revokt.indexed written") { revokt.indexed = index }
        assertGuardFails("RevoktTrustManager.anchors written") { manager.anchors = anchors }
        assertGuardFails("Revokt.indexed written") { onThread(loaderName) { revokt.indexed = index } }
        assertGuardFails("RevoktTrustManager.anchors written") { onThread(loaderName) { manager.anchors = anchors } }
        onLoader {
            revokt.indexed = index
            manager.anchors = anchors
        }
        revokt.lock.withLock {
            revokt.indexed = index
            manager.anchors = anchors
        }
        assertNull(LockChecks.takeFailure())
    }

    @Test
    fun `a field under the setters' monitor throws off it`() {
        val type = Revokt::class.java
        val setterLock = type.getDeclaredField("setterLock").apply { isAccessible = true }
        val settings = type.getDeclaredField("settings").apply { isAccessible = true }
        val setSettings = type.getDeclaredMethod("setSettings", Settings::class.java).apply { isAccessible = true }
        val monitor = setterLock.get(revokt)
        val current = settings.get(revokt)
        assertGuardFails("Revokt.settings written") { setSettings.invoke(revokt, current) }
        synchronized(monitor) { setSettings.invoke(revokt, current) }
        // The public setters take the monitor themselves.
        revokt.enforcement = Enforcement.OBSERVE
        revokt.shadowPolicy = null
        assertNull(LockChecks.takeFailure())
    }
}
