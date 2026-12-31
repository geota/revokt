// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import android.os.Handler
import android.os.Looper
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktLogger
import dev.revokt.jsse.Revokt
import java.lang.ref.WeakReference
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * The §5.2 lifecycle observer (docs/spec/android.md "The lifecycle observer"): on the process's `onStart` it hands one
 * task to [executor] and returns, and the task takes the instance from [provider], starts a `CREATED` one and calls the
 * gated `syncIfDue()` without waiting for it. A provider, `start()` or `syncIfDue()` that throws (a `CLOSED` instance's
 * included) is logged through [logger] and that foreground skipped; the observer stays registered. A provider's throw
 * is a `WARN` each time; an instance's is a `WARN` the first time and a `DEBUG` while the same instance keeps failing,
 * so a closed instance or a start that cannot succeed does not log a stack trace at `WARN` at every foreground.
 *
 * This class and [LifecycleHook] are the only ones that name AndroidX Lifecycle, which is `compileOnly` (spec §3), so
 * nothing loads them unless [RevoktAndroid.syncOnForeground] found `ProcessLifecycleOwner`.
 */
internal class RevoktLifecycleObserver(
    private val provider: Revokt.Provider,
    private val executor: Executor = ObserverThread.executor,
    private val logger: RevoktLogger = RevoktAndroid.logger(),
) : DefaultLifecycleObserver {
    /** The instance whose failure was last logged at `WARN`, until a foreground on an instance succeeds. */
    @Volatile
    private var failing: WeakReference<Revokt>? = null

    /** Set by [LifecycleHook.unregister], so a registration still posted then adds nothing. */
    @Volatile
    internal var unregistered: Boolean = false

    override fun onStart(owner: LifecycleOwner) {
        executor.execute { syncOnForeground() }
    }

    /**
     * One foreground's work, on the observer thread: never on the main thread, since `start()` reads the disk. Any
     * exception from consumer code or the instance is logged and skips this foreground (android.md), so none reaches
     * the thread; an `Error` propagates.
     */
    @Suppress("TooGenericExceptionCaught")
    internal fun syncOnForeground() {
        val revokt =
            try {
                provider.revokt()
            } catch (e: Exception) {
                logger.log(LogLevel.WARN, "lifecycle observer: Revokt.Provider threw; no sync this foreground", e)
                return
            }
        try {
            // The worker's rule (spec §3): start a CREATED instance, idempotently and under the factory lock, so a
            // start() racing the app's own waits for it (§5.1 STARTING) and never starts twice.
            if (revokt.state.value.lifecycle == RevoktLifecycle.CREATED) revokt.start()
            // The automatic trigger is gated (§5.1 "The due-time gate"); the future is not waited for.
            revokt.syncIfDue()
            failing = null
        } catch (e: Exception) {
            val repeat = failing?.get() === revokt
            failing = WeakReference(revokt)
            val level = if (repeat) LogLevel.DEBUG else LogLevel.WARN
            logger.log(level, "lifecycle observer: start() or the sync threw; no sync this foreground", e)
        }
    }
}

/** The one thread every observer in the process runs its foreground work on, created at the first `onStart`. */
private object ObserverThread {
    val executor: ExecutorService by lazy {
        Executors.newSingleThreadExecutor { task -> Thread(task, "revokt-observer").apply { isDaemon = true } }
    }
}

/** Registers observers with `ProcessLifecycleOwner`; loaded only once [RevoktAndroid.syncOnForeground]'s guard passed. */
internal object LifecycleHook {
    /**
     * Adds an observer over [provider] to `ProcessLifecycleOwner`, at once on the main thread, else posted to the main
     * looper, since `LifecycleRegistry.addObserver` and `removeObserver` refuse any other thread. Returns the observer.
     */
    fun register(provider: Revokt.Provider): RevoktLifecycleObserver {
        val observer = RevoktLifecycleObserver(provider)
        onMain { if (!observer.unregistered) ProcessLifecycleOwner.get().lifecycle.addObserver(observer) }
        return observer
    }

    /**
     * Removes [observer], a [register] result, on the main thread as [register] adds it. On the main thread this can run
     * before a registration posted from another thread, which then adds nothing.
     */
    fun unregister(observer: Any) {
        val registered = observer as RevoktLifecycleObserver
        registered.unregistered = true
        onMain { ProcessLifecycleOwner.get().lifecycle.removeObserver(registered) }
    }

    /** Runs [action] at once on the main thread, else posts it to the main looper, which runs posts in order. */
    private fun onMain(action: Runnable) {
        val main = Looper.getMainLooper()
        if (Looper.myLooper() == main) action.run() else Handler(main).post(action)
    }
}
