// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import okio.ByteString
import okio.ByteString.Companion.toByteString

/** Where the certificate a path ends at comes from (spec §4.1 "Where a root comes from"). */
internal enum class AnchorOrigin(
    /** `root.isSystem`, null where the platform does not say: a condition is then asked with both values. */
    val isSystem: Boolean?,
) {
    /** The platform ships it as a trusted root. */
    SYSTEM(true),

    /** An anchor of the snapshot, where the platform says which roots it ships and this is not one. */
    ADDED(false),

    /** The platform does not say, or the certificate is neither a root it ships nor an anchor of the snapshot. */
    UNKNOWN(null),
}

/**
 * A root as two certificates of it share it: its subject, canonical or else as encoded, and its exact public key. Not its
 * bytes: Android can report the server's copy of a root it ships.
 */
internal data class RootIdentity(
    private val canonicalSubject: String?,
    private val subject: ByteString?,
    private val spkiHash: ByteString,
) {
    companion object {
        /** [cert]'s, its subject under [canonicaliser]. */
        fun of(
            cert: PathMatchCertificate,
            canonicaliser: (ByteArray) -> String?,
        ): RootIdentity {
            val canonical = Cert.canonical(canonicaliser, cert.subjectRaw)
            return RootIdentity(
                canonical,
                cert.subjectRaw.toByteString().takeIf { canonical == null },
                cert.spkiHash,
            )
        }
    }
}

/**
 * The roots the platform ships, indexed beside an anchor snapshot's own ([trusted]), so that [of] answers for any
 * certificate a path ends at. One in neither is `UNKNOWN`: a path without its root, a root shipped since the snapshot, one
 * the platform shipped before, or an anchor of one host's configuration all look like that.
 */
internal class AnchorOrigins private constructor(
    private val roots: Set<RootIdentity>,
    private val trusted: Set<RootIdentity>,
    private val complete: Boolean,
    private val canonicaliser: (ByteArray) -> String?,
) {
    /** The origin of the anchor [cert]; `UNKNOWN` for one that cannot be read (null). */
    fun of(cert: PathMatchCertificate?): AnchorOrigin {
        if (cert == null || roots.isEmpty()) return AnchorOrigin.UNKNOWN
        val root = RootIdentity.of(cert, canonicaliser)
        return when (root) {
            in roots -> AnchorOrigin.SYSTEM
            in trusted -> if (complete) AnchorOrigin.ADDED else AnchorOrigin.UNKNOWN
            else -> AnchorOrigin.UNKNOWN
        }
    }

    /** Whether [other] answers the same for every certificate. */
    fun sameAs(other: AnchorOrigins): Boolean =
        roots == other.roots && trusted == other.trusted && complete == other.complete

    override fun toString(): String = "AnchorOrigins(${roots.size} roots, complete=$complete)"

    companion object {
        /** The platform says nothing. */
        val NONE: AnchorOrigins = AnchorOrigins(emptySet(), emptySet(), complete = false) { null }

        /**
         * Over the shipped [roots], beside the snapshot's [anchors]; [complete] is false when an anchor that is not
         * among them could still be one, and [dropped] are roots the platform shipped before.
         */
        fun over(
            roots: Set<RootIdentity>,
            anchors: List<PathMatchCertificate>,
            complete: Boolean,
            dropped: Set<RootIdentity> = emptySet(),
            canonicaliser: (ByteArray) -> String?,
        ): AnchorOrigins =
            AnchorOrigins(
                roots,
                anchors.mapTo(HashSet()) { RootIdentity.of(it, canonicaliser) }.apply { removeAll(dropped) },
                complete,
                canonicaliser,
            )
    }
}
