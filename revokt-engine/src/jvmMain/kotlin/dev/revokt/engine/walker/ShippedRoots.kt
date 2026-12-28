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
 * be taken for one the user added. So one that an earlier read named is `UNKNOWN` once a read does not, and when a
 * snapshot was built without a read, no later one can tell the two apart: then no root is `ADDED`. A build reads them when
 * a policy [asks].
 */
@RevoktInternalApi
public class ShippedRoots(
    private val platformTrust: PlatformTrust,
    private val asks: () -> Boolean,
) {
    private val lock = Any()
    private val seen = HashSet<RootIdentity>()
    private var missed = false

    /** The origins beside [index]'s anchors, for one build: read at once when a policy asks, else when a condition does. */
    internal fun beside(index: CandidateIndex): Lazy<AnchorOrigins> {
        if (asks()) return lazyOf(read(index))
        synchronized(lock) { missed = true }
        return lazy { read(index) }
    }

    /** Nothing is said for null, a throw or no root. A root whose bytes or parse fail leaves the read incomplete. */
    @Suppress("TooGenericExceptionCaught") // A platform that cannot say which roots it ships says nothing.
    private fun read(index: CandidateIndex): AnchorOrigins =
        try {
            platformTrust.systemAnchors()?.let { shipped ->
                val parsed =
                    shipped.certificates.mapNotNull { root ->
                        PlatformRead
                            .encoded(root)
                            ?.let { (CertificateParser.parse(it) as? CertificateParse.Parsed)?.certificate }
                    }
                val complete = shipped.complete && parsed.size == shipped.certificates.size
                val roots = parsed.map { RootIdentity.of(MatchKeys.of(it), platformTrust::canonicalSubject) }.toSet()
                synchronized(lock) {
                    seen += roots
                    AnchorOrigins.over(
                        roots,
                        index.store,
                        complete && !missed,
                        dropped = seen - roots,
                        platformTrust::canonicalSubject,
                    )
                }
            }
        } catch (t: Throwable) {
            absorb(t)
            null
        } ?: AnchorOrigins.NONE
}
