// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.policy

import dev.revokt.KeyAlgorithm
import okio.ByteString

// What is known of one path for a condition (spec §4.1 "The facts"). Null is a value revokt cannot tell, which is tried as
// every value.

/** One certificate's key: its algorithm, its hash, and its RSA length, which is read only when a condition asks for it. */
internal class KeyFacts(
    val algorithm: KeyAlgorithm?,
    val spkiSha256: ByteString?,
    private val readRsaBits: () -> Int?,
) {
    val rsaBits: Int? by lazy(LazyThreadSafetyMode.NONE) { readRsaBits() }

    companion object {
        /** A certificate that was not read, or is missing. */
        val UNKNOWN: KeyFacts = KeyFacts(null, null) { null }
    }
}

/**
 * The first certificate's times, from its validity in milliseconds. A strict DER leaf has whole seconds from 1970 on
 * (§9.2); any other time, and a lifetime below zero, is unknown.
 */
internal class LeafFacts(
    notBeforeMillis: Long?,
    notAfterMillis: Long?,
) {
    private val from = seconds(notBeforeMillis)
    private val to = seconds(notAfterMillis)

    /** In seconds since 1970. */
    val notBefore: Long? get() = from
    val lifetimeSeconds: Long? get() = if (from == null || to == null) null else (to - from).takeIf { it >= 0 }

    private fun seconds(millis: Long?): Long? = millis?.takeIf { it >= 0 && it % MILLIS == 0L }?.div(MILLIS)

    companion object {
        private const val MILLIS = 1_000L

        /** A leaf that was not read. */
        val UNKNOWN: LeafFacts = LeafFacts(null, null)
    }
}

/** The path's root: whether the platform ships it, and the hash of its key. */
internal class RootFacts(
    val isSystem: Boolean?,
    val spkiSha256: ByteString?,
) {
    companion object {
        /** A path whose last certificate is not known to be its root. */
        val UNKNOWN: RootFacts = RootFacts(null, null)
    }
}
