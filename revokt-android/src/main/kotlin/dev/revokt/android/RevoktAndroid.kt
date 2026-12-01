// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.util.Log
import dev.revokt.LogLevel
import dev.revokt.RevoktLogger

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
