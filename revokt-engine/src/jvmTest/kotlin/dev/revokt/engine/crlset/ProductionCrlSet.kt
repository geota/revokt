// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import java.io.File

/**
 * The committed production CRX (`corpus/crlset/`, BSD-3-Clause): Google's low-memory CRLSet of `Sequence` 10970, fetched
 * 2026-12-07 through the `response=redirect` update check (references.md "#531 sources"). Its counts below are read
 * from the file itself.
 */
internal object ProductionCrlSet {
    const val FILE: String = "android-low-memory-10970.crx3"

    val crx: ByteArray by lazy {
        val dir = checkNotNull(System.getProperty("revokt.crlsetCorpus")) { "revokt.crlsetCorpus not set" }
        File(dir, FILE).readBytes()
    }

    /** `Cr24`, version, header length, then the 1,309-byte header. */
    const val ARCHIVE_OFFSET: Int = 12 + 1309
    const val SEQUENCE: Long = 10970
    const val NOT_AFTER: Long = 1796927482

    /** 177 `BlockedSPKIs` and 9 `BlockedInterceptionSPKIs`, which join them. */
    const val BLOCKED: Int = 186

    /** `KnownInterceptionSPKIs` is `null`; the 9 `BlockedInterceptionSPKIs` join it. */
    const val KNOWN_INTERCEPTION: Int = 9
    const val PARENTS: Int = 210
    const val SERIALS: Int = 1088
}
