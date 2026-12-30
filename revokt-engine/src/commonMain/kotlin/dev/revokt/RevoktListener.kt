// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * Receives a `Revokt`'s events and state changes (spec §4, §5.1 "Listeners"), on the executor it was registered with.
 * That executor's `execute` must hand the task off to another thread and return without blocking: the handshake thread
 * calls it, so a direct executor (`Runnable::run`) or a pool under `CallerRunsPolicy` runs listener code on the
 * handshake thread, and one that blocks in `execute` blocks the handshake. A throw from either method is caught and
 * counted in `RevoktCounters.listenerFailures`, and delivery goes on. After a fatal error (a `VirtualMachineError` other
 * than `StackOverflowError`), which propagates, the next delivery starts again at the event whose call threw: delivery
 * is at least once after a fatal error.
 */
public interface RevoktListener {
    /**
     * One verdict, in sequence order. A listener that falls behind misses the events the ring dropped before it read
     * them, and sees the gap as a jump in [RevoktEvent.sequence].
     */
    public fun onVerdict(event: RevoktEvent)

    /**
     * The Java alternative to `revokt.state`, delivered as that `StateFlow` is: the current state at registration, then
     * conflated and distinct, so a slow listener gets the latest state and may skip intermediate ones, and never
     * receives one state twice in a row. A state is not ordered against events: it can arrive before an event that was
     * enqueued before it was published.
     */
    public fun onStateChanged(state: RevoktState) {}
}
