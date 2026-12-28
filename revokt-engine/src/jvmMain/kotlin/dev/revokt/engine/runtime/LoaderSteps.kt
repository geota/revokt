// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.LogLevel
import dev.revokt.RevoktLogger
import dev.revokt.engine.walker.firstFatal
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.keepFirst
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog

/**
 * Runs [block], logging a throw as [what]; returns the first fatal error of the two, null for none, for the start task or
 * the reset to deliver at its end.
 */
@Suppress("TooGenericExceptionCaught") // §5.1: every loader task catches Throwable.
internal fun RevoktLogger.guarded(
    what: String,
    block: () -> Unit,
): Throwable? =
    try {
        block()
        null
    } catch (t: Throwable) {
        restoreInterrupt(t)
        firstFatal(t) { safeLog(LogLevel.ERROR, what, t) }
    }

/** Logs [t], which a sync threw: the first fatal error of [earlier], [t] and the logger, null for none. */
internal fun RevoktLogger.syncThrew(
    t: Throwable,
    earlier: Throwable? = null,
): Throwable? =
    firstFatal(earlier?.let { keepFirst(it, t) } ?: t) {
        val what = if (isFatal(t)) "the sync threw a fatal error, rethrown" else "the sync threw"
        safeLog(LogLevel.ERROR, what, t)
    }

/**
 * [t], which ended the first sync before it ran, as the callers that joined it get it: the clock's
 * `InterruptedException` wrapped, since it is the loader's and no caller's thread was interrupted (spec §4 `sync`).
 */
internal fun forCallers(t: Throwable): Throwable =
    if (t is InterruptedException) IllegalStateException("the clock was interrupted before the first sync", t) else t
