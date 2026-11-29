// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.Finding
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktListener
import dev.revokt.RevoktState
import dev.revokt.Verdict
import dev.revokt.engine.walker.isFatal
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One `Revokt`'s listeners and the event ring between its handshakes and them (spec §4 `addListener`, §5.1
 * "Listeners" and flow step 3b). The handshake thread enqueues under one short lock, then, for each listener, CASes its
 * `drainScheduled` flag and submits one drain task to its executor; delivery happens on that executor, which must hand
 * the task off: an executor that runs it inline (a direct executor, `CallerRunsPolicy`) or blocks in `execute` runs
 * listener code on, or blocks, the handshake thread.
 *
 * - **Occupancy**: the ring and the side queue hold only events some listener's drain has not copied; a drain advances
 *   its cursor past a slice when it copies it, so once every cursor passed an event it is released, and a drop counts
 *   only an event no drain had taken.
 * - **Overflow**: an event is `Rejected`-priority when its verdict is `Rejected` or carries `Finding.Exempted`. Into a
 *   full ring an `Accepted` event evicts the oldest `Accepted` one, or is itself dropped when the ring holds none, and a
 *   `Rejected`-priority one evicts the oldest `Accepted` one, each drop counting `droppedEvents`; into a ring of
 *   `Rejected`-priority events only, a `Rejected`-priority one moves the ring's oldest to the side queue, whose own
 *   oldest is dropped when it is full (`droppedRejectedEvents`).
 * - **Drain**: a listener's cursor starts at the tail when it registers, so it sees only later events. Its task copies
 *   the pending slice and advances the cursor past it under the lock, delivers it outside, each call under its own
 *   catch (`listenerFailures`), then clears the flag and re-checks for events or a state that arrived meanwhile, so no
 *   wake-up is lost. A fatal error from a call propagates, and the next drain delivers the rest of that slice first,
 *   starting with the event whose call threw: at least once after a fatal error.
 * - **State**: [publishState] hands each listener the latest state, delivered by the same task before its events:
 *   conflated and distinct, as the `StateFlow` is, the current state included at registration. So a state can arrive
 *   before events enqueued earlier.
 *
 * Nothing is enqueued, and no drop counted, while no listener is registered. A throwing `execute` removes that
 * registration and counts `listenerFailures` (a fatal error propagates once it is removed). `@RevoktInternalApi`: the
 * JVM binding's plumbing.
 */
@RevoktInternalApi
public class Listeners internal constructor(
    private val counters: StatusCounters,
    private val ringCapacity: Int = RevoktLimits.EVENT_RING_CAPACITY,
    private val sideCapacity: Int = RevoktLimits.REJECTED_QUEUE_CAPACITY,
) {
    /** The ring lock: guards [ring], [side], [tail], [state] and each registration's cursor and pending state. */
    private val lock = Any()

    /** In sequence order. */
    private val ring = ArrayDeque<Entry>()

    /** In sequence order, every entry older than the ring's (one moves here only from a ring of its own priority). */
    private val side = ArrayDeque<Entry>()

    /** The last sequence assigned; 0 before the first event. */
    private var tail = 0L

    /** The last state published; null before the first. */
    private var state: RevoktState? = null

    /** Written under [lock], copy-on-write; read without it by [active]. */
    @Volatile
    private var registrations: List<Registration> = emptyList()

    /** Whether any listener is registered: a handshake builds no event otherwise. */
    public val active: Boolean get() = registrations.isNotEmpty()

    /**
     * Registers [listener] on [executor] (spec §4 `addListener`): it sees only events enqueued from now on, and the
     * current state first. A listener already registered (the same instance, `===`) stays as it is, on its first
     * executor, so nothing is delivered or counted twice.
     */
    public fun add(
        listener: RevoktListener,
        executor: Executor,
    ) {
        val registration = Registration(listener, executor)
        val wake =
            synchronized(lock) {
                if (registrations.any { it.listener === listener }) return
                registration.cursor = tail
                registration.pendingState = state
                registrations = registrations + registration
                state != null
            }
        if (wake) schedule(registration)
    }

    /** Removes [listener]'s registration (spec §4 `removeListener`), if any; a running drain stops at its next event. */
    public fun remove(listener: RevoktListener) {
        synchronized(lock) {
            val gone = registrations.firstOrNull { it.listener === listener } ?: return
            gone.active = false
            registrations = registrations - gone
            release()
        }
    }

    /**
     * Hands each listener the state [read] returns, read under the ring lock, so two publishers racing each other leave
     * the later value last (spec §4 `RevoktListener.onStateChanged`).
     */
    public fun publishState(read: () -> RevoktState) {
        val wake =
            synchronized(lock) {
                val current = read()
                state = current
                registrations.onEach { it.pendingState = current }
            }
        wake.forEach(::schedule)
    }

    /**
     * Enqueues the event [build] makes for the next sequence (spec §5.1 flow step 3b), on the handshake thread, and
     * wakes every listener; nothing while no listener is registered. [build] runs under the ring lock, so it only
     * assembles values computed before.
     */
    internal fun emit(build: (sequence: Long) -> RevoktEvent) {
        val wake =
            synchronized(lock) {
                if (registrations.isEmpty()) return
                release()
                enqueue(Entry(build(++tail)))
                registrations
            }
        wake.forEach(::schedule)
    }

    /** Puts [entry] into the ring, under the overflow rules; under [lock]. */
    private fun enqueue(entry: Entry) {
        if (ring.size < ringCapacity) {
            ring.addLast(entry)
            return
        }
        val oldestAccepted = ring.indexOfFirst { !it.rejected }
        when {
            oldestAccepted >= 0 -> {
                ring.removeAt(oldestAccepted)
                counters.droppedEvent()
            }

            !entry.rejected -> {
                // A ring of Rejected-priority events only: the Accepted event never takes their room.
                counters.droppedEvent()
                return
            }

            else -> {
                if (side.size >= sideCapacity) {
                    side.removeFirst()
                    counters.droppedRejectedEvent()
                }
                side.addLast(ring.removeFirst())
            }
        }
        ring.addLast(entry)
    }

    /** Releases every entry all cursors have passed, and everything when no listener is registered; under [lock]. */
    private fun release() {
        val current = registrations
        if (current.isEmpty()) {
            ring.clear()
            side.clear()
            return
        }
        val passed = current.minOf { it.cursor }
        while (side.isNotEmpty() && side.first().sequence <= passed) side.removeFirst()
        while (ring.isNotEmpty() && ring.first().sequence <= passed) ring.removeFirst()
    }

    /**
     * Runs [block], flow step 3b's work on the handshake thread, under one catch: a non-fatal throw counts
     * `listenerFailures` and never reaches step 4; a fatal one propagates (spec §5.5).
     */
    internal fun guarded(block: () -> Unit) {
        try {
            block()
        } catch (
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            failed(t)
        }
    }

    /**
     * Submits [registration]'s drain unless one is already scheduled. A throwing `execute` (a shut-down executor's
     * `RejectedExecutionException`, or any other throwable) removes the registration, then counts `listenerFailures`;
     * a fatal error (spec §5.5) propagates once the registration is removed and its flag cleared.
     */
    private fun schedule(registration: Registration) {
        if (!registration.active || !registration.scheduled.compareAndSet(false, true)) return
        try {
            registration.executor.execute { drain(registration) }
        } catch (
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            synchronized(lock) {
                registration.active = false
                registrations = registrations - registration
                release()
            }
            registration.scheduled.set(false)
            failed(t)
        }
    }

    /** One drain task, on the listener's executor: passes until nothing is left, or the listener is removed. */
    private fun drain(registration: Registration) {
        try {
            do {
                val more = pass(registration)
            } while (more && registration.scheduled.compareAndSet(false, true))
        } catch (
            // Only a fatal error gets here (deliver catches the rest): the next enqueue schedules a drain again.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            registration.scheduled.set(false)
            throw t
        }
    }

    /**
     * One pass: under the lock, the latest state taken and the slice copied (a fatal error's undelivered rest first),
     * the cursor advanced past it and its room released; then the state and the slice delivered, the flag cleared and
     * the re-check. Whether anything arrived after the slice was copied; false once the listener is removed.
     */
    private fun pass(registration: Registration): Boolean {
        val pendingState: RevoktState?
        val slice: List<RevoktEvent>
        synchronized(lock) {
            if (!registration.active) return false
            pendingState = registration.pendingState
            registration.pendingState = null
            slice = registration.carried + pending(registration.cursor)
            registration.carried = emptyList()
            registration.cursor = tail
            release()
        }
        var next = 0
        try {
            if (pendingState != null && pendingState != registration.delivered) {
                registration.delivered = pendingState
                deliver { registration.listener.onStateChanged(pendingState) }
            }
            while (next < slice.size) {
                if (!registration.active) return false
                deliver { registration.listener.onVerdict(slice[next]) }
                next++
            }
        } catch (
            // Only a fatal error gets here: the next drain delivers the rest, from the event whose call threw.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            synchronized(lock) { registration.carried = slice.subList(next, slice.size).toList() }
            throw t
        }
        registration.scheduled.set(false)
        return synchronized(lock) {
            registration.active && (tail > registration.cursor || registration.pendingState != null)
        }
    }

    /** Every event after [cursor] still held, in sequence order; under [lock]. */
    private fun pending(cursor: Long): List<RevoktEvent> =
        buildList {
            side.forEach { if (it.sequence > cursor) add(it.event) }
            ring.forEach { if (it.sequence > cursor) add(it.event) }
        }

    /** Runs one listener call; a non-fatal throw counts `listenerFailures` (spec §5.5's catch rule), a fatal one propagates. */
    private inline fun deliver(call: () -> Unit) {
        try {
            call()
        } catch (
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            failed(t)
        }
    }

    /** Counts [t], a listener's or an executor's throw, as `listenerFailures`; a fatal one propagates (spec §5.5). */
    private fun failed(t: Throwable) {
        if (isFatal(t)) throw t
        // A listener or an executor that was interrupted: counted, the interrupt kept.
        if (t is InterruptedException) Thread.currentThread().interrupt()
        counters.listenerFailure()
    }

    /** What the ring holds now, for tests: the ring's and the side queue's sizes. */
    internal fun held(): Pair<Int, Int> = synchronized(lock) { ring.size to side.size }

    private class Entry(
        val event: RevoktEvent,
    ) {
        val sequence: Long get() = event.sequence

        /** `Rejected` priority: exempted evidence never leaves the audit stream under load. */
        val rejected: Boolean =
            event.verdict is Verdict.Rejected || event.verdict.findings.any { it is Finding.Exempted }
    }

    private class Registration(
        val listener: RevoktListener,
        val executor: Executor,
    ) {
        /** Guarded by the ring lock: the last sequence this listener's drain copied. */
        var cursor = 0L

        /** Guarded by the ring lock: the undelivered rest of a slice whose delivery a fatal error stopped. */
        var carried: List<RevoktEvent> = emptyList()

        /** Guarded by the ring lock: the latest state not yet taken by a drain. */
        var pendingState: RevoktState? = null

        /** The last state delivered; only the drain, one at a time, touches it. */
        var delivered: RevoktState? = null

        @Volatile
        var active = true

        val scheduled = AtomicBoolean(false)
    }
}
