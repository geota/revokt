// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * Receives a `Revokt`'s events and state changes (spec §4, §5.1 "Listeners"), on the executor it was registered with,
 * never on a handshake thread. A throw from either method is caught and counted in `RevoktStatus.listenerFailures`, and
 * delivery goes on.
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
     * receives one state twice in a row.
     */
    public fun onStateChanged(state: RevoktState) {}
}
