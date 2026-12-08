// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteSct
import dev.revokt.Finding
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.walker.DetachedMatchKeys
import dev.revokt.engine.walker.LruMap
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.absorb
import dev.revokt.engine.walker.lruMap
import okio.ByteString
import kotlin.time.Duration
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * A trust manager's bounded cache (spec §5.1 "Caches", trust-managers.md): at most `capacity` entries, the least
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

/**
 * Flow step 2's `pathKey` (spec §5.1): the chain hash, the anchor snapshot's id, and host' only where decision step 4
 * would run with a host (Android's verified chain, so a `PLATFORM` result is keyed with the host); null on the JVM.
 */
internal class PathKey(
    val chainHash: ByteString,
    val anchorSnapshotId: Long,
    val host: String?,
) {
    override fun equals(other: Any?): Boolean =
        other is PathKey &&
            chainHash == other.chainHash &&
            anchorSnapshotId == other.anchorSnapshotId &&
            host == other.host

    override fun hashCode(): Int = (chainHash.hashCode() * 31 + anchorSnapshotId.hashCode()) * 31 + host.hashCode()
}

/**
 * Whether decide's [decision] may be cached, in the path cache and, through its verdict, the verdict cache (spec
 * trust-managers.md "Caches"): not when step 6's `build` threw, and not when a `Finding.VerifierError` left it short
 * of `FOUND`, since a verifier error may be transient and is never remembered (step 6; the cross-call memo keeps
 * `VERIFIED` only). A `FOUND` decision whose `VerifierError` came from a branch the walk left stays cacheable.
 */
internal fun cacheableDecision(decision: PathDecision): Boolean =
    !decision.buildThrew &&
        (decision.path.status == PathStatus.FOUND || decision.findings.none { it is Finding.VerifierError })

/**
 * A path-cache entry (spec trust-managers.md "Caches"): what decision steps 1 to 6 returned, holding no complete
 * certificate encoding or parse: the path, the detail, the leaf-issuer keys, the leaf's [serial] and [scts] (so a hit
 * queries step 7 without a parse) and decide's [findings], verbatim. [read] records which presented certificates
 * decide read, so an exemption on a hit reads exactly those from the live chain and sees the bytes the miss's saw.
 * [detachedMatchKeys] holds the detached L1/L2 keys of a step-4 or fallback path, so a hit need not call its builder again.
 */
internal class PathEntry private constructor(
    val path: Finding.Path,
    val detail: PathDetail,
    val issuerKeys: List<ByteString>,
    val serial: ByteArray?,
    val scts: List<CrliteSct>,
    val findings: List<Finding>,
    private val read: BooleanArray,
    private val detachedMatchKeys: List<DetachedMatchKeys?>?,
) {
    /**
     * The decision a hit hands to steps 7 and 8 for the live [chain] under [key]: the stored path, the detail with
     * `cacheHit` and the key's `anchorSnapshotId`, and parses read from [chain] only when an exemption asks for them.
     */
    fun decision(
        chain: PresentedCertificates,
        key: PathKey,
    ): PathDecision =
        PathDecision(
            path,
            detail.hit(key.anchorSnapshotId),
            issuerKeys,
            serial,
            scts,
            findings,
            buildThrew = false,
            parses = LiveParses(chain, read),
            detachedMatchKeys = detachedMatchKeys,
        )

    companion object {
        /** The entry for [decision], which decide returned for [chain]. */
        fun of(
            decision: PathDecision,
            chain: PresentedCertificates,
        ): PathEntry =
            PathEntry(
                decision.path,
                decision.detail,
                decision.issuerKeys,
                decision.serial,
                decision.scts,
                decision.findings,
                BooleanArray(chain.size) { chain.wasRead(it) },
                decision.detachedMatchKeys?.toList(),
            )
    }
}

/**
 * A path-cache hit's parses (spec trust-managers.md "Caches": the exemption's `PresentedChain` is rebuilt from the
 * call's live `chain`): certificate `i` of [chain] is read and parsed on first get, and only where the miss's decide
 * read it ([read]), so its bytes are the bytes read; a parse the parser rejects, or a read that throws anything but a
 * fatal error, is null, as decide drops it.
 */
private class LiveParses(
    private val chain: PresentedCertificates,
    private val read: BooleanArray,
) : AbstractList<ParsedCertificate?>() {
    override val size: Int get() = read.size

    @Suppress("TooGenericExceptionCaught") // §5.5's rule: every throwable but a fatal error is caught
    override fun get(index: Int): ParsedCertificate? {
        if (!read[index]) return null
        return try {
            (chain.parse(index) as? CertificateParse.Parsed)?.certificate
        } catch (t: Throwable) {
            absorb(t)
            null
        }
    }
}

/**
 * One handshake's view of its trust manager's path cache (spec §5.1 flow step 2): [lookup] under [key], counting a
 * hit on [onHit], and [store] of a fresh decision, only a [cacheableDecision] with bounded detached match keys.
 */
internal class PathSlot(
    private val cache: TtlCache<PathKey, PathEntry>,
    private val key: PathKey,
    private val onHit: () -> Unit,
) {
    /** The cached decision for the live [chain], or null on a miss. */
    fun lookup(chain: PresentedCertificates): PathDecision? = cache[key]?.decision(chain, key)?.also { onHit() }

    /** Caches [decision], which decide returned for the live [chain] under this key, when it is cacheable. */
    fun store(
        decision: PathDecision,
        chain: PresentedCertificates,
    ) {
        if (cacheableDecision(decision) && detachedKeysFit(decision.detachedMatchKeys)) {
            cache.put(key, PathEntry.of(decision, chain))
        }
    }
}

/** The cache entry's bound only: the live path and the verdict cache are unchanged. Count by subtraction (B163). */
private fun detachedKeysFit(keys: List<DetachedMatchKeys?>?): Boolean {
    if (keys == null) return true
    if (keys.size > RevoktLimits.MAX_DEPTH + 1) return false
    var remaining = RevoktLimits.MAX_PRESENTED_BYTES
    for (key in keys) {
        val bytes = key?.sizeBytes ?: 0L
        if (bytes > remaining) return false
        remaining -= bytes
    }
    return true
}
