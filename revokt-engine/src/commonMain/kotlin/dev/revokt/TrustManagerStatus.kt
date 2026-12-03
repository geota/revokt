// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * One trust manager's anchor snapshot, cache hits and anchor-refresh failures (spec §4
 * `RevoktTrustManager.status()`): cheap to take, and not atomic across fields. A trust manager reports one only while
 * its owning `Revokt` is `STARTED`; while it is `CREATED` or `CLOSED` it runs flow step 1 only and reports null. An
 * output type: a value with a private constructor and an internal builder, equal by content except
 * [anchorSnapshotAgeMillis], a timing field.
 */
public class TrustManagerStatus private constructor(
    builder: Builder,
) {
    // The constructor takes its Builder, so the accessor Kotlin emits for the nested Builder keeps one signature as
    // fields are added (the class is growable).

    /**
     * The anchors in the current anchor snapshot: `getAcceptedIssuers()`'s, duplicates and anchors the parser rejects
     * included, less any whose `getEncoded()` threw.
     */
    public val anchorCount: Int = builder.anchorCount

    /** The current anchor snapshot's id, which keys both caches; a `refreshAnchors()` that finds new anchors advances it. */
    public val anchorSnapshotId: Long? = builder.anchorSnapshotId

    /** How long ago the current anchor snapshot was built, on the wall clock. A timing field. */
    public val anchorSnapshotAgeMillis: Long? = builder.anchorSnapshotAgeMillis

    /** Path-cache hits on this trust manager. */
    public val pathCacheHits: Long = builder.pathCacheHits

    /** Verdict-cache hits on this trust manager. */
    public val verdictCacheHits: Long = builder.verdictCacheHits

    /** `refreshAnchors()` rebuilds that failed, each keeping the snapshot before it. */
    public val anchorRefreshFailures: Long = builder.anchorRefreshFailures

    /** When the last failed rebuild ended, on the wall clock; null while none has failed. */
    public val lastAnchorRefreshFailedAtMillis: Long? = builder.lastAnchorRefreshFailedAtMillis

    /** A builder holding this status's values. */
    internal fun newBuilder(): Builder =
        Builder().also {
            it.anchorCount = anchorCount
            it.anchorSnapshotId = anchorSnapshotId
            it.anchorSnapshotAgeMillis = anchorSnapshotAgeMillis
            it.pathCacheHits = pathCacheHits
            it.verdictCacheHits = verdictCacheHits
            it.anchorRefreshFailures = anchorRefreshFailures
            it.lastAnchorRefreshFailedAtMillis = lastAnchorRefreshFailedAtMillis
        }

    /** Every field but the timing field, named, in declaration order: equality, hashing and [toString] read this list. */
    private fun fields(): List<Pair<String, Any?>> =
        listOf(
            "anchorCount" to anchorCount,
            "anchorSnapshotId" to anchorSnapshotId,
            "pathCacheHits" to pathCacheHits,
            "verdictCacheHits" to verdictCacheHits,
            "anchorRefreshFailures" to anchorRefreshFailures,
            "lastAnchorRefreshFailedAtMillis" to lastAnchorRefreshFailedAtMillis,
        )

    override fun equals(other: Any?): Boolean = other is TrustManagerStatus && fields() == other.fields()

    override fun hashCode(): Int = fields().hashCode()

    override fun toString(): String =
        fields().joinToString(prefix = "TrustManagerStatus(", postfix = ")") { (name, value) -> "$name=$value" }

    /** Builds a [TrustManagerStatus] for the runtime and tests: every count 0 and every nullable field null until set. */
    @RevoktInternalApi
    public class Builder {
        public var anchorCount: Int = 0
        public var anchorSnapshotId: Long? = null
        public var anchorSnapshotAgeMillis: Long? = null
        public var pathCacheHits: Long = 0
        public var verdictCacheHits: Long = 0
        public var anchorRefreshFailures: Long = 0
        public var lastAnchorRefreshFailedAtMillis: Long? = null

        public fun build(): TrustManagerStatus = TrustManagerStatus(this)
    }
}
