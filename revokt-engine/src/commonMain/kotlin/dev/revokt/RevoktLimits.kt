// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import kotlin.jvm.JvmField

/**
 * The documented limits of spec §5.1 ("Limits" table), named exactly as the table names them; every duration is in
 * milliseconds (the spec's convention: time fields are stored as millis). Public are only the download and record caps
 * the builder raises (spec §4 `limits { }`): `@JvmField val`, never `const val`, so a value is read at
 * runtime rather than inlined into consumers. The walker budgets and the other limits are internal (#221), and a
 * limit joins this object when the feature that reads it is built. A change to any value is a `spec` PR.
 */
public object RevoktLimits {
    /** A path holds at most `MAX_DEPTH + 1` certificates including the terminal. */
    internal val MAX_DEPTH: Int = 16

    /** Presented certificates beyond which the chain is `Budget(EXPLORATION_BUDGET)` without a walk. */
    internal val MAX_PRESENTED: Int = 64

    /** Summed presented DER beyond which the chain is `Budget(EXPLORATION_BUDGET)` without a walk. */
    internal val MAX_PRESENTED_BYTES: Long = 1L shl 20

    /**
     * The walk's one work budget: candidates explored per walk, memo hits and candidates the issuer rules refuse
     * included, a loop not; the next one ends the walk `Budget(EXPLORATION_BUDGET)`. Each exploration makes at most
     * one verifier call, so it bounds those too.
     */
    internal val MAX_EXPLORED: Int = 256

    /** The PKIX fallback is skipped for longer presented chains. */
    internal val FALLBACK_MAX_PRESENTED: Int = 8

    /** Path-cache entries per trust manager, `caches { pathEntries }`'s default (spec §5.1 "Caches"). */
    internal val PATH_CACHE_ENTRIES: Int = 256

    /** A path-cache entry's life in milliseconds, absolute from insertion on the monotonic `TimeSource`. */
    internal val PATH_CACHE_TTL: Long = 10L * 60 * 1_000

    internal val CROSS_CALL_MEMO_ENTRIES: Int = 1_024

    internal val ENGINE_CLOSE_DRAIN: Long = 5_000

    internal val FETCH_TIMEOUT: Long = 30_000

    /** Verdict-cache entries per trust manager, `caches { verdictEntries }`'s default (spec §5.1 "Caches"). */
    internal val VERDICT_CACHE_ENTRIES: Int = 1_024

    /** A verdict-cache entry's life in milliseconds, absolute from insertion on the monotonic `TimeSource`. */
    internal val VERDICT_CACHE_TTL: Long = 60_000

    /** Acceptance-memo entries per trust manager, the 3-arg null-host retry memo (spec §5.1 flow step 1). */
    internal val ACCEPTANCE_MEMO_ENTRIES: Int = 1_024

    /** An acceptance-memo entry's life in milliseconds, absolute from insertion on the monotonic `TimeSource`. */
    internal val ACCEPTANCE_MEMO_TTL: Long = 24L * 60 * 60 * 1_000

    /**
     * The least time in milliseconds between two anchor-snapshot rebuilds of one trust manager, on the monotonic
     * `TimeSource` (spec §5.1 limits, §4 `refreshAnchors`).
     */
    internal val ANCHOR_REFRESH_MIN_INTERVAL: Long = 60_000

    /** Per-certificate DER size; a larger certificate is a dropped candidate, or `PARSE_FAILED(OVERSIZE)` for the leaf. */
    internal val MAX_CERT_BYTES: Int = 262_144

    @JvmField public val MAX_FILTER_BYTES: Long = 16L shl 20

    @JvmField public val MAX_JSON_BYTES: Long = 4L shl 20

    @JvmField public val MAX_X5U_BYTES: Long = 64L shl 10

    /**
     * Records a changeset may keep after channel filtering; more is rejected before any body fetch. 1,024: at about four
     * deltas a day, some 256 days, so the cap does not freeze a shipped client; the per-file caps still bound the bodies.
     */
    @JvmField public val MAX_CHANGESET_RECORDS: Int = 1_024

    /**
     * Records an `INTERMEDIATES` changeset may hold, in place of [MAX_CHANGESET_RECORDS] (spec §7.4 "Records"); more is
     * `TOO_MANY_RECORDS` before any body fetch. It also caps the bundle's central directory at `2 ×` the cap `+ 1`
     * entries. Mozilla's collection held 1,903 records on 2026-12-06.
     */
    @JvmField public val MAX_PRELOAD_RECORDS: Int = 8_192

    /** The listener ring's capacity: events no listener has read yet (spec §5.1 "Listeners"). */
    internal val EVENT_RING_CAPACITY: Int = 64

    /** The side queue's capacity: `Rejected`-priority events the full ring moved out, no listener has read yet. */
    internal val REJECTED_QUEUE_CAPACITY: Int = 4_096

    internal val MAX_BACKOFF: Long = 24L * 60 * 60 * 1_000

    /** §7.1 "poll at most every 6 h": the spacing after a poll that did not fail, before the jitter (#147). */
    internal val POLL_INTERVAL: Long = 6L * 60 * 60 * 1_000

    /** The jitter added to [POLL_INTERVAL], uniform in `[0, POLL_JITTER)`: it only lengthens the wait (#147). */
    internal val POLL_JITTER: Long = 36L * 60 * 1_000

    /** The shortest wait between two scheduled syncs, so a `Retry-After: 0` cannot loop the loader (#147). */
    internal val MIN_POLL_DELAY: Long = 60_000
}
