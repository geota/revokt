// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.engine.evaluate.TtlCache
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.security.cert.X509Certificate
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeSource

/**
 * One trust manager's acceptance memo (spec §5.1 flow step 1, `ACCEPTANCE_MEMO_ENTRIES` / `ACCEPTANCE_MEMO_TTL`): the
 * (chain hash, host') pairs for which a Socket or SSLEngine overload's flow step 1 returned, so the platform accepted
 * that chain for that host. Only a hit lets the Android 3-arg overload retry its extension call without a host.
 *
 * LRU-bounded at [entries], each entry living `ACCEPTANCE_MEMO_TTL` from its insertion on [timeSource], absolute (a hit
 * never extends it); independent of the path and verdict caches, and keyed without the anchor snapshot id, so neither a
 * cache eviction nor `refreshAnchors()` empties it. Nothing but [accepted] writes it: never a 3-arg call, never
 * `Revokt.evaluate`. Safe for concurrent handshake threads. `@RevoktInternalApi`: the JVM binding's plumbing.
 */
@RevoktInternalApi
public class AcceptanceMemo(
    entries: Int = RevoktLimits.ACCEPTANCE_MEMO_ENTRIES,
    timeSource: TimeSource = TimeSource.Monotonic,
) {
    private val memo =
        TtlCache<AcceptanceKey, Unit>(entries, RevoktLimits.ACCEPTANCE_MEMO_TTL.milliseconds, timeSource)

    /**
     * Records that the platform accepted [chain] at [host], the host' a Socket or SSLEngine overload found (flow step
     * 2's `acceptanceMemo.put(chainHash, host')`); called right after that overload's flow step 1 returned, before any
     * lifecycle or `Enforcement` check.
     */
    public fun accepted(
        chain: Array<out X509Certificate?>?,
        host: String?,
    ) {
        memo.put(AcceptanceKey(chainHash(chain), host), Unit)
    }

    /** Whether a live entry holds ([chain]'s hash, [host]), [host] being host' already. */
    public fun holds(
        chain: Array<out X509Certificate?>?,
        host: String?,
    ): Boolean = memo[AcceptanceKey(chainHash(chain), host)] != null

    /** The entries held, expired ones not yet replaced included; for tests. */
    internal val size: Int get() = memo.size

    /** Flow step 2's `chainHash` of [chain], as the verdict and path caches key it. */
    private fun chainHash(chain: Array<out X509Certificate?>?): ByteString =
        PlatformCertificates(chain?.toList().orEmpty()).chainSha256().toByteString()
}

/** The acceptance memo's key (spec §5.1 flow step 1): (`chainHash`, `host'`), nothing else. */
private class AcceptanceKey(
    val chainHash: ByteString,
    val host: String?,
) {
    override fun equals(other: Any?): Boolean =
        other is AcceptanceKey && chainHash == other.chainHash && host == other.host

    override fun hashCode(): Int = chainHash.hashCode() * 31 + host.hashCode()
}
