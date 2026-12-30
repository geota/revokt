// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.walker.absorb
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.Objects

/**
 * The roots a platform ships as trusted (spec §4.1 "Where a root comes from"), `PlatformTrust.systemAnchors()`'s answer. They
 * decide `root.isSystem` in a [DistrustCondition] and nothing else. A value type: equality is by content.
 */
@RevoktInternalApi
public class SystemAnchors private constructor(
    certificates: List<X509Certificate>,
    /** Whether every shipped root could be read. When false, a root that is not listed may still be one. */
    public val complete: Boolean,
) {
    /** The roots read, in an unmodifiable list. */
    public val certificates: List<X509Certificate> = Collections.unmodifiableList(certificates.toList())

    override fun equals(other: Any?): Boolean =
        other is SystemAnchors && certificates == other.certificates && complete == other.complete

    override fun hashCode(): Int = Objects.hash(certificates, complete)

    override fun toString(): String = "SystemAnchors(${certificates.size} certificates, complete=$complete)"

    @RevoktInternalApi
    public companion object {
        /** The shipped roots [certificates]; [complete] is false when an entry could not be read. */
        @JvmStatic
        public fun of(
            certificates: List<X509Certificate>,
            complete: Boolean,
        ): SystemAnchors = SystemAnchors(certificates, complete)

        /**
         * The entries of [store] whose alias [ships] says the platform shipped, or null when there is none: a store
         * without marks says nothing about its roots. Throws what [store] throws when its aliases cannot be read.
         */
        @RevoktInternalApi
        public fun read(
            store: KeyStore,
            ships: (alias: String) -> Boolean,
        ): SystemAnchors? {
            val marked = store.aliases().toList().filter(ships)
            if (marked.isEmpty()) return null
            val read = marked.mapNotNull { certificate(store, it) }
            return SystemAnchors(read, complete = read.size == marked.size)
        }

        @Suppress("TooGenericExceptionCaught") // One unreadable entry leaves the answer incomplete, whatever it throws.
        private fun certificate(
            store: KeyStore,
            alias: String,
        ): X509Certificate? =
            try {
                store.getCertificate(alias) as? X509Certificate
            } catch (t: Throwable) {
                absorb(t)
                null
            }
    }
}
