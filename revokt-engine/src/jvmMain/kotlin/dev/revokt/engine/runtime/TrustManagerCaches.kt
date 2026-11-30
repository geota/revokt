// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.engine.evaluate.PathEntry
import dev.revokt.engine.evaluate.PathKey
import dev.revokt.engine.evaluate.PathSlot
import dev.revokt.engine.evaluate.TtlCache
import okio.ByteString
import java.util.concurrent.atomic.LongAdder
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeSource

/**
 * One trust manager's path and verdict caches (spec §5.1 "Caches", trust-managers.md), which `Revokt.evaluate` on that
 * trust manager shares: LRU-bounded at [pathEntries] and [verdictEntries] (`caches { }`), each entry living
 * `PATH_CACHE_TTL` or `VERDICT_CACHE_TTL` from its insertion on [timeSource], the monotonic `TimeSource`, a hit
 * never extending it. Safe for concurrent handshake threads. `@RevoktInternalApi`: the JVM binding's plumbing.
 */
@RevoktInternalApi
public class TrustManagerCaches(
    pathEntries: Int = RevoktLimits.PATH_CACHE_ENTRIES,
    verdictEntries: Int = RevoktLimits.VERDICT_CACHE_ENTRIES,
    timeSource: TimeSource = TimeSource.Monotonic,
) {
    internal val paths = TtlCache<PathKey, PathEntry>(pathEntries, RevoktLimits.PATH_CACHE_TTL.milliseconds, timeSource)

    internal val verdicts =
        TtlCache<VerdictKey, Evaluation>(verdictEntries, RevoktLimits.VERDICT_CACHE_TTL.milliseconds, timeSource)

    private val pathHits = LongAdder()
    private val verdictHits = LongAdder()

    /** Path-cache hits on this trust manager (spec §4 `TrustManagerStatus.pathCacheHits`). */
    public val pathCacheHits: Long get() = pathHits.sum()

    /** Verdict-cache hits on this trust manager (spec §4 `TrustManagerStatus.verdictCacheHits`). */
    public val verdictCacheHits: Long get() = verdictHits.sum()

    /** The path cache under [key], one handshake's slot, counting its hit. */
    internal fun pathSlot(key: PathKey): PathSlot = PathSlot(paths, key) { pathHits.increment() }

    /** The live cached evaluation under [key], counted as a hit; null on a miss. */
    internal fun verdict(key: VerdictKey): Evaluation? = verdicts[key]?.also { verdictHits.increment() }

    /** The `caches { }` defaults, from `RevoktLimits`, for the JVM binding's builder. */
    @RevoktInternalApi
    public companion object {
        /** `caches { pathEntries }`'s default, `PATH_CACHE_ENTRIES` (spec §5.1 limits). */
        public val DEFAULT_PATH_ENTRIES: Int = RevoktLimits.PATH_CACHE_ENTRIES

        /** `caches { verdictEntries }`'s default, `VERDICT_CACHE_ENTRIES` (spec §5.1 limits). */
        public val DEFAULT_VERDICT_ENTRIES: Int = RevoktLimits.VERDICT_CACHE_ENTRIES
    }
}

/**
 * Flow step 2's verdict-cache key (spec §5.1): (`chainHash`, `host'`, `gen.epoch`, `anchorSnapshotId`, `policyEpoch`,
 * `shadowPolicyEpoch`), each the value the handshake read once and evaluated under, so a generation publish, a dataset
 * leaving `pending`, an anchor change, or a policy or shadow-policy setter call misses.
 */
internal class VerdictKey(
    val chainHash: ByteString,
    val host: String?,
    val generationEpoch: Long,
    val anchorSnapshotId: Long,
    val policyEpoch: Long,
    val shadowPolicyEpoch: Long,
) {
    override fun equals(other: Any?): Boolean =
        other is VerdictKey &&
            chainHash == other.chainHash &&
            host == other.host &&
            generationEpoch == other.generationEpoch &&
            anchorSnapshotId == other.anchorSnapshotId &&
            policyEpoch == other.policyEpoch &&
            shadowPolicyEpoch == other.shadowPolicyEpoch

    override fun hashCode(): Int {
        var h = chainHash.hashCode()
        h = h * 31 + host.hashCode()
        h = h * 31 + generationEpoch.hashCode()
        h = h * 31 + anchorSnapshotId.hashCode()
        h = h * 31 + policyEpoch.hashCode()
        return h * 31 + shadowPolicyEpoch.hashCode()
    }
}
