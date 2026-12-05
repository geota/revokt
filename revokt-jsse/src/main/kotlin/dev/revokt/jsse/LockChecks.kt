// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import java.util.concurrent.atomic.AtomicReference

/**
 * The facade's lock and thread guards (#462): every `…Locked` function of [Revokt] and its helpers checks that the
 * factory lock ([Revokt.lock]) is held, and every field marked "Guarded by" or "written under" checks its writer, so
 * a helper that took its own lock or `synchronized(this)` in place of [Revokt.lock] fails the suite instead of racing
 * in production. Off unless the JVM runs with `-Drevokt.lockChecks=true`, which revokt's own test tasks set (the
 * `revokt.jvm-library` and `revokt.android-library` conventions); [enabled] is read once into a `static final` field,
 * so with it off each guard is one constant branch the JIT folds away, and nothing is evaluated.
 */
internal object LockChecks {
    /** The system property that turns the guards on. */
    const val PROPERTY: String = "revokt.lockChecks"

    /**
     * Whether the guards run: [PROPERTY] read once, at class initialisation; off where a security manager refuses the
     * read, so the guards never change what a consumer's JVM does.
     */
    @JvmStatic
    val enabled: Boolean =
        try {
            java.lang.Boolean.getBoolean(PROPERTY)
        } catch (
            @Suppress("SwallowedException") e: SecurityException,
        ) {
            false
        }

    /**
     * The first guard that failed since the last [takeFailure], on any thread: the loader's executor swallows what its
     * tasks throw, so revokt-jsse's test extension reads it after each test.
     */
    private val failure = AtomicReference<IllegalStateException?>()

    /** Records the failed guard [what] (the first one is kept) and throws it. */
    fun fail(what: String): Nothing {
        val e = IllegalStateException("$what outside its guard on ${Thread.currentThread().name} (#462)")
        failure.compareAndSet(null, e)
        throw e
    }

    /** The first guard that failed since the last call, cleared; null when none did. */
    fun takeFailure(): IllegalStateException? = failure.getAndSet(null)
}

/**
 * Fails ([LockChecks.fail]) naming [what] when the guards are on ([LockChecks.enabled]) and [held] is false; with them
 * off, [held] is never called. [held] states the guard: the factory lock held, or the writers a field allows.
 */
internal inline fun checkGuard(
    what: String,
    held: () -> Boolean,
) {
    if (LockChecks.enabled && !held()) LockChecks.fail(what)
}
