// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.util.Log
import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.jsse.Revokt

/** revokt-android's entry points beside the builder members (spec §3 module table). */
public object RevoktAndroid {
    /** The tag every line carries (spec §3 `RevoktLogger`). */
    private const val TAG = "revokt"

    private val logger =
        RevoktLogger { level, message, cause ->
            val priority = level.priority()
            // Android's own level gate: a tag logs INFO and above unless `setprop log.tag.revokt` says otherwise, so
            // DEBUG is hidden by default, as the JVM logger's DEBUG is under java.util.logging's default INFO level.
            if (Log.isLoggable(TAG, priority)) {
                val line = if (cause == null) message else message + '\n' + trace(cause)
                Log.println(priority, TAG, line)
            }
        }

    /**
     * A logger over `android.util.Log` with tag `revokt` (spec §3 `RevoktLogger`), the default logger on an Android
     * runtime with revokt-android on the class path: [LogLevel.DEBUG] logs at `Log.DEBUG`, [LogLevel.INFO] at
     * `Log.INFO`, [LogLevel.WARN] at `Log.WARN` and [LogLevel.ERROR] at `Log.ERROR`, each only where
     * `Log.isLoggable("revokt", priority)`. The message and the cause are logged as revokt gives them, as
     * `RevoktLoggers.jul()` logs them; the cause's stack trace follows the message (its `toString()` where
     * `Log.getStackTraceString` gives none). The same instance every call; kept by the consumer R8 rules, since
     * revokt-jsse finds it by name.
     */
    @JvmStatic
    public fun logger(): RevoktLogger = logger

    /**
     * Syncs on each process foreground, for apps without WorkManager (spec §3, docs/spec/android.md "The lifecycle
     * observer"): registers an observer with AndroidX Lifecycle's `ProcessLifecycleOwner` whose `onStart` takes the
     * instance from [provider], starts a `CREATED` one and runs the gated sync, which fetches nothing within
     * `POLL_INTERVAL` − 1 h of the last successful sync. That work runs on one daemon thread, `revokt-observer`, never on
     * the main thread, and `onStart` returns at once. A provider or `start()` that throws, or a closed instance, is
     * logged at `WARN` through [logger] and that foreground skipped.
     *
     * Call it once, in `Application.onCreate`: each call adds an observer. Off the main thread the registration is
     * posted to the main looper. Without AndroidX Lifecycle (`androidx.lifecycle:lifecycle-process`) on the class path
     * it registers nothing and returns.
     */
    @JvmStatic
    @OptIn(RevoktInternalApi::class)
    public fun observeLifecycle(provider: Revokt.Provider) {
        registerObserver(provider)
    }

    /**
     * [observeLifecycle]'s work: the observer it registered, or null without AndroidX Lifecycle. Typed [Any] so that
     * this class names no type that extends a Lifecycle one. revokt-android-work's `RevoktWork.install` registers its
     * observer through it, and `RevoktWork.uninstall` removes that one through [unregisterObserver] (spec §3).
     */
    @RevoktInternalApi
    @JvmStatic
    public fun registerObserver(provider: Revokt.Provider): Any? =
        if (lifecyclePresent()) LifecycleHook.register(provider) else null

    /**
     * Removes [observer], one that [registerObserver] returned, from `ProcessLifecycleOwner`: at once on the main
     * thread, else posted to the main looper, behind a registration posted before it.
     */
    @RevoktInternalApi
    @JvmStatic
    public fun unregisterObserver(observer: Any) {
        LifecycleHook.unregister(observer)
    }
}

/** The class `observeLifecycle` needs, looked up without initialising it (spec §3: AndroidX Lifecycle is compileOnly). */
private const val PROCESS_LIFECYCLE_OWNER = "androidx.lifecycle.ProcessLifecycleOwner"

/** Whether AndroidX Lifecycle's `ProcessLifecycleOwner` resolves, the `Class.forName` guard of spec §3. */
private fun lifecyclePresent(): Boolean =
    try {
        Class.forName(PROCESS_LIFECYCLE_OWNER, false, RevoktAndroid::class.java.classLoader)
        true
    } catch (_: ClassNotFoundException) {
        false
    } catch (_: LinkageError) {
        false
    }

private fun LogLevel.priority(): Int =
    when (this) {
        LogLevel.DEBUG -> Log.DEBUG
        LogLevel.INFO -> Log.INFO
        LogLevel.WARN -> Log.WARN
        LogLevel.ERROR -> Log.ERROR
    }

/**
 * [cause]'s stack trace, or its `toString()` where `Log.getStackTraceString` gives nothing: it returns "" for any chain
 * holding an `UnknownHostException`, which would leave a DNS failure without its cause.
 */
private fun trace(cause: Throwable): String = Log.getStackTraceString(cause).ifEmpty { cause.toString() }
