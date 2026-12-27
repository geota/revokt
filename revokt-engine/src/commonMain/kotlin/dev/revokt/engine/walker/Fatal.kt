// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

/**
 * Spec §5.5's catch rule: true for a `VirtualMachineError` other than `StackOverflowError`, the only throwables a catch
 * of consumer or server-driven code rethrows. Everything else, a `StackOverflowError` or a consumer's
 * `NotImplementedError` included, is caught.
 */
internal expect fun isFatal(t: Throwable): Boolean

/**
 * On the JVM, sets the current thread's interrupt flag again when [t] is an `InterruptedException`: the code that threw
 * it cleared the flag, and a catch that absorbs the throw would lose it for good. A no-op elsewhere.
 */
internal expect fun restoreInterrupt(t: Throwable)

/**
 * §5.5's catch rule at a catch of consumer code (a verifier, canonicaliser, fallback, exemption, logger, a
 * throwable's `toString`, an engine's `coverageEndMillis`) and at the boundary: rethrows [t]
 * when it [isFatal], and otherwise [restoreInterrupt]s, so the caller still sees the interrupt.
 */
internal fun absorb(t: Throwable) {
    if (isFatal(t)) throw t
    restoreInterrupt(t)
}

/**
 * Runs [step], the cleanup or reporting that follows [earlier] (null when nothing threw), and returns the first fatal
 * error ([isFatal]) of the two, null for none: a throw of [step] never takes the place of an earlier fatal error, which
 * keeps it as a suppressed one, while a fatal error of [step] does take over from an earlier throw that is not fatal. A
 * throw of [step] that is not fatal propagates when no fatal error came before it.
 */
@Suppress("TooGenericExceptionCaught") // Whatever the step throws, the first fatal error decides.
internal fun firstFatal(
    earlier: Throwable?,
    step: () -> Unit,
): Throwable? {
    val first = earlier?.takeIf(::isFatal)
    try {
        step()
    } catch (t: Throwable) {
        if (first == null && !isFatal(t)) throw t
        restoreInterrupt(t)
        return if (first == null) keepFirst(t, earlier) else keepFirst(first, t)
    }
    return first
}

/**
 * [kept] with [other] (null for none) recorded in it as suppressed: the error to deliver. When recording runs out of
 * memory itself, a [kept] that is fatal stays, and one that is not gives way to that fatal error.
 */
@Suppress("TooGenericExceptionCaught") // Recording never replaces a fatal error, whatever it throws.
internal fun keepFirst(
    kept: Throwable,
    other: Throwable?,
    record: (Throwable, Throwable) -> Unit = Throwable::addSuppressed,
): Throwable {
    if (other == null || other === kept) return kept
    return try {
        record(kept, other)
        kept
    } catch (t: Throwable) {
        if (isFatal(kept) || !isFatal(t)) kept else t
    }
}

/** [step] after [earlier], which the caller delivers itself: throws only a fatal error that is the first ([firstFatal]). */
internal fun afterThrow(
    earlier: Throwable?,
    step: () -> Unit,
) {
    val first = firstFatal(earlier, step)
    if (first != null && first !== earlier) throw first
}
