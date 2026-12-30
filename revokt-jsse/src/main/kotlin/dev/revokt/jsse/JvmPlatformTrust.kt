// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevoktInternalApi
import dev.revokt.SystemAnchors
import java.io.File
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/**
 * The JVM's [PlatformTrust] (spec §3, §5.3).
 *
 * - [defaultDelegate] is the default `TrustManagerFactory`'s `X509ExtendedTrustManager` over the default trust store
 *   (`TrustManagerFactory.getDefaultAlgorithm()`, `init(null as KeyStore?)`, the providers in their configured order:
 *   SunJSSE's on a stock JDK, a FIPS provider where one is configured, as the JDK's own default `SSLContext` resolves
 *   it), created on first use and the same instance afterwards; `IllegalStateException` when the factory offers none,
 *   and, with the cause, when the JDK cannot make the factory.
 * - [requiresExtendedDelegate] is true: SunJSSE applies algorithm constraints and endpoint identification only to an
 *   `X509ExtendedTrustManager`, so fronting a plain one would drop them.
 * - [verifiedChain] is null: the JDK's trust manager exposes no verified path; every chain is `RECONSTRUCTED`.
 * - [cleanedChain], the 3-arg overload's return, is the presented chain as a list (spec §5.1 overload table): OkHttp
 *   cleans it itself on the JVM.
 * - [isSameTrustConfiguration] is the delegate's public `boolean isSameTrustConfiguration(String, String)` when it
 *   declares one, else true, as `X509TrustManagerExtensions` answers for such a delegate (`RevoktTrustManagerTest`).
 * - [pathBuilder] is one [PkixPathBuilderFallback], `CertPathBuilder("PKIX")` over the snapshot's anchors.
 * - [anchors] is the delegate's `getAcceptedIssuers()`; a null array is the empty set.
 * - [systemAnchors] are the entries of the JDK's own `lib/security/cacerts` whose alias carries the ` [jdk` mark the JDK
 *   gives the roots it ships, whatever store the delegate reads; null when that file cannot be read, or has no such entry,
 *   as one a Linux distribution replaced.
 * - `canonicalSubject` is the interface default, `X500Principal.getName(CANONICAL)`.
 *
 * The default `platformTrust` off Android (spec §4).
 */
@RevoktInternalApi
public class JvmPlatformTrust : PlatformTrust {
    private val delegate: X509ExtendedTrustManager by lazy {
        val factory = defaultFactory()
        checkNotNull(factory.trustManagers.filterIsInstance<X509ExtendedTrustManager>().firstOrNull()) {
            "the default TrustManagerFactory (${factory.algorithm}, ${factory.provider.name}) offers no " +
                "X509ExtendedTrustManager (spec §5.3)"
        }
    }

    private fun defaultFactory(): TrustManagerFactory {
        val algorithm = TrustManagerFactory.getDefaultAlgorithm()
        try {
            val factory = TrustManagerFactory.getInstance(algorithm)
            factory.init(null as KeyStore?)
            return factory
        } catch (e: GeneralSecurityException) {
            throw IllegalStateException("the default TrustManagerFactory ($algorithm) cannot be made", e)
        }
    }

    private val fallback = PkixPathBuilderFallback()

    override fun defaultDelegate(): X509TrustManager = delegate

    override fun requiresExtendedDelegate(): Boolean = true

    @Throws(CertificateException::class)
    override fun verifiedChain(
        delegate: X509TrustManager,
        chain: Array<X509Certificate>,
        host: String?,
    ): List<X509Certificate>? = null

    @Throws(CertificateException::class)
    override fun cleanedChain(
        delegate: X509TrustManager,
        chain: Array<X509Certificate>,
        host: String?,
    ): List<X509Certificate> = chain.toList()

    /**
     * The delegate's answer when it declares the method, as Android's `RootTrustManager` does, else true. A method this
     * code cannot invoke, and a checked exception from it, throw an unchecked `IllegalStateException` (Android's
     * `X509TrustManagerExtensions` wraps them in a `RuntimeException`); the delegate's own unchecked throw propagates
     * unchanged.
     */
    override fun isSameTrustConfiguration(
        delegate: X509TrustManager,
        hostname1: String?,
        hostname2: String?,
    ): Boolean {
        // No such public method: one trust configuration, X509TrustManagerExtensions' default.
        val method = sameTrustConfigurationMethod(delegate) ?: return true
        val failure: Throwable =
            try {
                return method.invoke(delegate, hostname1, hostname2) as Boolean
            } catch (e: IllegalAccessException) {
                // A public method on a class this code cannot access: unchecked, as X509TrustManagerExtensions throws.
                IllegalStateException("isSameTrustConfiguration is not accessible on ${delegate.javaClass.name}", e)
            } catch (e: InvocationTargetException) {
                // The delegate's own unchecked throw propagates as it is; a checked one is wrapped, as Android does.
                val cause = e.cause
                if (cause is RuntimeException || cause is Error) {
                    cause
                } else {
                    IllegalStateException("isSameTrustConfiguration threw", cause ?: e)
                }
            }
        throw failure
    }

    override fun pathBuilder(): PathBuilderFallback = fallback

    override fun anchors(delegate: X509TrustManager): List<X509Certificate> {
        val issuers: Array<X509Certificate>? = delegate.acceptedIssuers
        return issuers?.toList().orEmpty()
    }

    override fun systemAnchors(): SystemAnchors? =
        System.getProperty("java.home")?.let { jdkAnchors(File(it, "lib/security/cacerts")) }
}

/** The roots the JDK marks as its own in [cacerts], as the JDK's `AnchorCertificates` finds them; null when it has none. */
@OptIn(RevoktInternalApi::class)
internal fun jdkAnchors(cacerts: File): SystemAnchors? =
    try {
        val store = KeyStore.getInstance("JKS")
        // No password: the certificates are read without the integrity check, as the JDK reads this file itself.
        cacerts.inputStream().use { store.load(it, null) }
        SystemAnchors.read(store) { " [jdk" in it }
    } catch (
        // A store that cannot be read, whatever it throws, does not say which roots ship.
        @Suppress("TooGenericExceptionCaught", "SwallowedException") e: Exception,
    ) {
        null
    }

/** [delegate]'s public `boolean isSameTrustConfiguration(String, String)`, or null when it declares none. */
private fun sameTrustConfigurationMethod(delegate: X509TrustManager): Method? =
    delegate.javaClass.methods.firstOrNull {
        it.name == "isSameTrustConfiguration" &&
            it.returnType == Boolean::class.javaPrimitiveType &&
            it.parameterTypes.contentEquals(arrayOf(String::class.java, String::class.java))
    }
