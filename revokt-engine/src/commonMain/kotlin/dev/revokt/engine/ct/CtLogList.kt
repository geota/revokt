// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import okio.ByteString

/**
 * One Certificate Transparency log that counts (ct-logs.md "Which logs count"): its public key [spki], a
 * SubjectPublicKeyInfo, its [operator], and whether it is [tiled] (a C2SP `static-ct-api` log). [p256] says that [spki]
 * is P-256 in its 91-byte form; a signature under any other key cannot be checked.
 */
internal class CtLog(
    val spki: ByteString,
    val operator: String,
    val tiled: Boolean,
    val p256: Boolean,
) {
    override fun toString(): String = "CtLog($operator, tiled=$tiled, p256=$p256)"
}

/**
 * The logs of one `CT_LOGS` generation that count, each under its log id, the SHA-256 of its key. Immutable and without
 * I/O, as the handshake path needs. A log the collection holds and this list does not is an unknown log to a reader.
 */
internal class CtLogList(
    val logs: Map<ByteString, CtLog>,
) {
    override fun toString(): String = "CtLogList(${logs.size} logs)"

    companion object {
        /** A list this old is not usable (ct-logs.md "Freshness"): 70 days, as in Chrome. */
        const val UNUSABLE_AT_MILLIS: Long = 70L * 24 * 60 * 60 * 1_000
    }
}
