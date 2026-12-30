// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import okio.ByteString
import okio.ByteString.Companion.toByteString
import kotlin.jvm.JvmSynthetic

/**
 * The trust anchors one trust manager walks against, read once (spec §4, §5.1 "Anchor snapshot"), as a
 * [PathBuilderFallback] gets them, which can keep what it parsed under [id] and [sha256]. A handshake reads the
 * current snapshot once and reports its [id] as `anchorSnapshotId` on the evaluation's `DEBUG` line. A value type: equality is by content,
 * and `ByteArray` getters return fresh copies. The PKIX fallback re-parses the anchors' bytes (§5.1 "PKIX fallback
 * contract").
 */
@RevoktInternalApi
public class AnchorSnapshot private constructor(
    builder: Builder,
) {
    // The constructor takes its Builder, so the accessor Kotlin emits for the nested Builder keeps one signature as
    // fields are added (the class is growable).

    /** A process-local counter, like the generation epoch; not stable across processes. */
    public val id: Long = requireNotNull(builder.id) { "id is not set" }

    private val digest: ByteString = requireNotNull(builder.sha256) { "sha256 is not set" }

    /** Each anchor's bytes, as [anchors] without the copies. */
    internal val anchorDers: List<ByteString> = builder.anchors

    /** When the anchors were read, on the instance's clock. */
    internal val createdMillis: Long = requireNotNull(builder.createdMillis) { "createdMillis is not set" }

    /** The `INTERMEDIATES` generation the candidate index holds, or null when it holds none. */
    @RevoktInternalApi
    @get:JvmSynthetic
    public val preloadGenerationId: String? = builder.preloadGenerationId

    /** The SHA-256 of the sorted anchor DERs as read (§5.3); stable across processes. A fresh copy. */
    public val sha256: ByteArray get() = digest.toByteArray()

    /** Each anchor's bytes as read (§5.3). Fresh copies. */
    public val anchors: List<ByteArray> get() = anchorDers.map { it.toByteArray() }

    /** A builder holding this snapshot's values. */
    internal fun newBuilder(): Builder =
        Builder()
            .id(id)
            .sha256(digest.toByteArray())
            .anchors(anchors)
            .createdMillis(createdMillis)
            .preloadGenerationId(preloadGenerationId)

    override fun equals(other: Any?): Boolean =
        other is AnchorSnapshot &&
            id == other.id &&
            digest == other.digest &&
            anchorDers == other.anchorDers &&
            createdMillis == other.createdMillis &&
            preloadGenerationId == other.preloadGenerationId

    override fun hashCode(): Int = listOf(id, digest, anchorDers, createdMillis, preloadGenerationId).hashCode()

    // An anchor prints as the SHA-256 of its DER: a snapshot holds a whole trust store.
    override fun toString(): String =
        "AnchorSnapshot(id=$id, sha256=${digest.hex()}, anchors=${anchorDers.map { it.sha256().hex() }}, " +
            "createdMillis=$createdMillis, preloadGenerationId=$preloadGenerationId)"

    /** Builds an [AnchorSnapshot] for tests and fakes. */
    internal class Builder {
        internal var id: Long? = null
            private set
        internal var sha256: ByteString? = null
            private set
        internal var anchors: List<ByteString> = emptyList()
            private set
        internal var createdMillis: Long? = null
            private set
        internal var preloadGenerationId: String? = null
            private set

        public fun id(id: Long): Builder = apply { this.id = id }

        public fun sha256(sha256: ByteArray): Builder = apply { this.sha256 = sha256.toByteString() }

        /** Replaces the anchors with copies of [ders]. */
        public fun anchors(ders: List<ByteArray>): Builder = apply { anchors = ders.map { it.toByteString() } }

        /** Replaces the anchors with [ders] itself, an immutable snapshot's, so both share one list. */
        internal fun anchorDers(ders: List<ByteString>): Builder = apply { anchors = ders }

        public fun createdMillis(millis: Long): Builder = apply { createdMillis = millis }

        public fun preloadGenerationId(id: String?): Builder = apply { preloadGenerationId = id }

        public fun build(): AnchorSnapshot = AnchorSnapshot(this)
    }
}
