// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.RevoktInternalApi
import dev.revokt.engine.walker.LruMap
import dev.revokt.engine.walker.lruMap
import kotlin.time.Duration
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * The acceptance memo's bounded TTL store (spec §5.1 flow step 1): at most `capacity` entries, the least
 * recently used evicted first, safe for concurrent handshake threads ([lruMap]). Each entry lives [ttl] from its
 * insertion on [timeSource], the monotonic `TimeSource`: absolute, so a hit never extends it, and an expired entry is
 * a miss.
 */
internal class TtlCache<K : Any, V : Any>(
    capacity: Int,
    private val ttl: Duration,
    private val timeSource: TimeSource,
) {
    private class Entry<V>(
        val value: V,
        val expires: TimeMark,
    )

    private val map: LruMap<K, Entry<V>> = lruMap(capacity)

    /** The live value under [key], or null when there is none or it has expired. */
    operator fun get(key: K): V? {
        val entry = map[key] ?: return null
        return if (entry.expires.hasPassedNow()) null else entry.value
    }

    /** Stores [value] under [key] for [ttl] from now, replacing any entry there. */
    fun put(
        key: K,
        value: V,
    ) {
        map.put(key, Entry(value, timeSource.markNow() + ttl))
    }

    /** The entries held, expired ones not yet replaced included. */
    val size: Int get() = map.size
}
