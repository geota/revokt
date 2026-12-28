// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyStoreException
import java.security.KeyStoreSpi
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.Date
import java.util.Enumeration

/** A read-only `AndroidCAStore` over [entries], which a provider creates by its class. */
internal class CaStoreSpi : KeyStoreSpi() {
    override fun engineAliases(): Enumeration<String> = Collections.enumeration(entries.keys)

    override fun engineGetCertificate(alias: String): Certificate? = entries[alias]

    override fun engineLoad(
        stream: InputStream?,
        password: CharArray?,
    ) = Unit

    override fun engineContainsAlias(alias: String): Boolean = alias in entries

    override fun engineSize(): Int = entries.size

    override fun engineIsKeyEntry(alias: String): Boolean = false

    override fun engineIsCertificateEntry(alias: String): Boolean = alias in entries

    override fun engineGetKey(
        alias: String,
        password: CharArray?,
    ): Key? = null

    override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null

    override fun engineGetCreationDate(alias: String): Date? = null

    override fun engineGetCertificateAlias(cert: Certificate): String? = null

    override fun engineSetKeyEntry(
        alias: String,
        key: Key,
        password: CharArray?,
        chain: Array<out Certificate>?,
    ): Unit = throw KeyStoreException("read-only")

    override fun engineSetKeyEntry(
        alias: String,
        key: ByteArray,
        chain: Array<out Certificate>?,
    ): Unit = throw KeyStoreException("read-only")

    override fun engineSetCertificateEntry(
        alias: String,
        cert: Certificate,
    ): Unit = throw KeyStoreException("read-only")

    override fun engineDeleteEntry(alias: String): Unit = throw KeyStoreException("read-only")

    override fun engineStore(
        stream: OutputStream?,
        password: CharArray?,
    ): Unit = throw KeyStoreException("read-only")

    companion object {
        @Volatile var entries: Map<String, X509Certificate?> = emptyMap()
    }
}
