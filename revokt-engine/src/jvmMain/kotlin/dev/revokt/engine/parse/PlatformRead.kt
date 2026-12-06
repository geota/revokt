// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import java.security.cert.X509Certificate

/**
 * How the JVM binding reads a platform certificate (spec §5.3): its `getEncoded()`, which the engine parses once, as it
 * is, whichever provider made the object. There is no second read: a parse failure fails the certificate, as in webpki
 * and mozilla::pkix (test-plan.md §9.2).
 */
internal object PlatformRead {
    /**
     * [certificate]'s `getEncoded()`, or null when it throws an `Exception` or returns null: no bytes. An `Error`
     * propagates, to the caller's catch boundary (spec §5.5). No getter blocks, but one that wraps an interrupt keeps
     * the flag.
     */
    @Suppress("TooGenericExceptionCaught") // §5.3: a getEncoded() that throws leaves the certificate with no bytes
    fun encoded(certificate: X509Certificate): ByteArray? =
        try {
            certificate.encoded
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        } catch (_: Exception) {
            null
        }
}
