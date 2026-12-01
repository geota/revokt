// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.net.http.X509TrustManagerExtensions
import android.os.Build
import android.os.StrictMode
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Android's [PlatformTrust] (spec §3, §4 `platformTrust`, §5.2 and `android.md`), the default `platformTrust` on an
 * Android runtime, which revokt-jsse finds by this class's name (the consumer R8 rules keep it).
 *
 * - [defaultDelegate] is the default `TrustManagerFactory`'s `X509TrustManager` over the default trust store
 *   (`TrustManagerFactory.getDefaultAlgorithm()`, `init(null as KeyStore?)`): the network security config's
 *   `RootTrustManager`. Created on first use, the same instance afterwards; `IllegalStateException` when the factory
 *   offers none.
 * - [requiresExtendedDelegate] is false: Android has no SunJSSE checks a plain delegate would drop.
 * - [verifiedChain] is `X509TrustManagerExtensions(delegate).checkServerTrusted(chain, authType, host)`, its last
 *   element the anchor; null for a plain delegate, one that `X509TrustManagerExtensions` refuses with
 *   `IllegalArgumentException`. The authType is [AUTH_TYPE], `UNKNOWN`, as `Revokt.evaluate` passes (spec §4: Conscrypt
 *   only requires a non-empty authType).
 * - [cleanedChain], the 3-arg overload's return over a plain delegate, is the path OkHttp 4.12's
 *   `BasicCertificateChainCleaner(BasicTrustRootIndex(anchors)).clean(chain, host)` builds over the delegate's anchors,
 *   its failure a [CertificateException], as is a throw reading the anchors (B45).
 * - [isSameTrustConfiguration] is `X509TrustManagerExtensions(delegate).isSameTrustConfiguration(h1, h2)` from API 28,
 *   never a reflective lookup there; true over a plain delegate, which has one trust configuration.
 * - [pathBuilder] is one [PkixPathBuilderFallback], the platform's PKIX `CertPathBuilder` through ojluni.
 * - [anchors] is the delegate's `getAcceptedIssuers()` (a null array the empty set), read under
 *   `StrictMode.allowThreadDiskReads()` whatever the delegate and the thread, the previous policy restored in a
 *   `finally` (spec §5.1 "Anchor snapshot"); the index build runs outside, in the caller.
 * - `canonicalSubject` is the interface default, `X500Principal.getName(CANONICAL)`.
 */
public class AndroidPlatformTrust : PlatformTrust {
    private val delegate: X509TrustManager by lazy {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        checkNotNull(factory.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()) {
            "the default TrustManagerFactory (${factory.algorithm}, ${factory.provider.name}) offers no " +
                "X509TrustManager (spec §5.2)"
        }
    }

    private val fallback = PkixPathBuilderFallback()

    override fun defaultDelegate(): X509TrustManager = delegate

    override fun requiresExtendedDelegate(): Boolean = false

    @Throws(CertificateException::class)
    override fun verifiedChain(
        delegate: X509TrustManager,
        chain: Array<X509Certificate>,
        host: String?,
    ): List<X509Certificate>? = extensionsOf(delegate)?.checkServerTrusted(chain, AUTH_TYPE, host)

    @Throws(CertificateException::class)
    override fun cleanedChain(
        delegate: X509TrustManager,
        chain: Array<X509Certificate>,
        host: String?,
    ): List<X509Certificate> {
        val anchors =
            try {
                anchors(delegate)
            } catch (
                // A throwing getAcceptedIssuers() is a CertificateException (android.md); a fatal error propagates.
                @Suppress("TooGenericExceptionCaught") e: Exception,
            ) {
                throw CertificateException("getAcceptedIssuers() threw; no path for the 3-arg return (spec §5.2)", e)
            }
        return BasicChainCleaner(anchors).clean(chain.toList())
    }

    override fun isSameTrustConfiguration(
        delegate: X509TrustManager,
        hostname1: String?,
        hostname2: String?,
    ): Boolean {
        // A plain delegate has one trust configuration.
        val extensions = extensionsOf(delegate) ?: return true
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            extensions.isSameTrustConfiguration(hostname1, hostname2)
        } else {
            delegateSameTrustConfiguration(delegate, hostname1, hostname2)
        }
    }

    override fun pathBuilder(): PathBuilderFallback = fallback

    override fun anchors(delegate: X509TrustManager): List<X509Certificate> {
        val previous = StrictMode.allowThreadDiskReads()
        val issuers: Array<X509Certificate>? =
            try {
                delegate.acceptedIssuers
            } finally {
                StrictMode.setThreadPolicy(previous)
            }
        return issuers?.toList().orEmpty()
    }

    override fun toString(): String = "AndroidPlatformTrust"

    private companion object {
        /** The authType of every extension call: `UNKNOWN`, as `Revokt.evaluate` passes; Conscrypt only rejects an empty one. */
        const val AUTH_TYPE = "UNKNOWN"

        /** [delegate]'s extensions, or null for a plain delegate, one without the 3-arg `checkServerTrusted`. */
        fun extensionsOf(delegate: X509TrustManager): X509TrustManagerExtensions? =
            try {
                X509TrustManagerExtensions(delegate)
            } catch (
                // The documented refusal of a plain delegate.
                @Suppress("SwallowedException") e: IllegalArgumentException,
            ) {
                null
            }

        /**
         * Below API 28, where `X509TrustManagerExtensions.isSameTrustConfiguration` is not public: the delegate's own
         * public `isSameTrustConfiguration(String, String)` (`RootTrustManager` declares it from API 24, and the
         * hidden-API restrictions start at API 28), else true; its unchecked throw propagates, and a checked one or an
         * inaccessible method is an unchecked `IllegalStateException`, as `X509TrustManagerExtensions` wraps them.
         */
        fun delegateSameTrustConfiguration(
            delegate: X509TrustManager,
            hostname1: String?,
            hostname2: String?,
        ): Boolean {
            val method: Method =
                delegate.javaClass.methods.firstOrNull {
                    it.name == "isSameTrustConfiguration" &&
                        it.returnType == Boolean::class.javaPrimitiveType &&
                        it.parameterTypes.contentEquals(arrayOf(String::class.java, String::class.java))
                } ?: return true
            val failure: Throwable =
                try {
                    return method.invoke(delegate, hostname1, hostname2) as Boolean
                } catch (e: IllegalAccessException) {
                    IllegalStateException("isSameTrustConfiguration is not accessible on ${delegate.javaClass.name}", e)
                } catch (e: InvocationTargetException) {
                    val cause = e.cause
                    if (cause is RuntimeException ||
                        cause is Error
                    ) {
                        cause
                    } else {
                        IllegalStateException("isSameTrustConfiguration threw", cause ?: e)
                    }
                }
            throw failure
        }
    }
}
