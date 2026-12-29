// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.PlatformTrust
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.PlatformRead

/**
 * The roots [platformTrust] ships, over the life of one instance (spec §4.1 "Where a root comes from"). A delegate can go
 * on trusting a root the platform has since dropped, as the JDK's does after an upgrade in place, and such a root must not
 * be taken for one the user added. So one that an earlier read named is `UNKNOWN` once a read does not. When a snapshot was
 * built without a read, or a read failed or was not complete, no later one can tell the two apart: then no root is `ADDED`
 * for the rest of the instance's life. A build reads them when something [asks]: a policy's condition, or a source of
 * `CT_LOGS` (spec §5.7, row 3).
 */
@RevoktInternalApi
public class ShippedRoots(
    private val platformTrust: PlatformTrust,
    private val asks: () -> Boolean,
) {
    private val lock = Any()
    private val seen = HashSet<RootIdentity>()
    private var missed = false

    /** The origins beside [index]'s anchors, for one build: read at once when it [asks], else on first use. */
    internal fun beside(index: CandidateIndex): Lazy<AnchorOrigins> {
        if (asks()) return lazyOf(read(index))
        synchronized(lock) { missed = true }
        return lazy { read(index) }
    }

    /** What one read named, and whether that was every root the platform ships. */
    private class Named(
        val roots: Set<RootIdentity>,
        val complete: Boolean,
    )

    private fun read(index: CandidateIndex): AnchorOrigins {
        val named = named()
        return synchronized(lock) {
            if (named?.complete != true) missed = true
            if (named == null) return@synchronized AnchorOrigins.NONE
            seen += named.roots
            AnchorOrigins.over(
                named.roots,
                index.store,
                !missed,
                dropped = seen - named.roots,
                platformTrust::canonicalSubject,
            )
        }
    }

    /** Null for null, a throw or no root. A root whose bytes or parse fail leaves the read incomplete. */
    @Suppress("TooGenericExceptionCaught") // A platform that cannot say which roots it ships says nothing.
    private fun named(): Named? =
        try {
            platformTrust.systemAnchors()?.takeIf { it.certificates.isNotEmpty() }?.let { shipped ->
                val parsed =
                    shipped.certificates.mapNotNull { root ->
                        PlatformRead
                            .encoded(root)
                            ?.let { (CertificateParser.parse(it) as? CertificateParse.Parsed)?.certificate }
                    }
                Named(
                    parsed.map { RootIdentity.of(MatchKeys.of(it), platformTrust::canonicalSubject) }.toSet(),
                    shipped.complete && parsed.size == shipped.certificates.size,
                )
            }
        } catch (t: Throwable) {
            absorb(t)
            null
        }
}
