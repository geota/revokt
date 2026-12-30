// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

/**
 * What revokt needs from a platform's TLS stack (spec §3, §5.2, §5.3): the default trust manager, its trust anchors, the
 * verified chain decision step 4 takes, the 3-arg overload's return, the PKIX fallback and the name equality the walker
 * relates certificates by. The JVM's is `JvmPlatformTrust` (revokt-jsse); Android's is `AndroidPlatformTrust`
 * (revokt-android). Both are final, and revokt picks one by itself. An app that trusts other roots passes its own trust
 * manager to `Revokt.trustManager` or `Revokt.sslContext` (spec §3).
 */
@RevoktInternalApi
public interface PlatformTrust {
    /**
     * The platform's default trust manager, the delegate a `Revokt` captures at `build()`. A platform that has none is an
     * `IllegalStateException`, which `build()` lets through.
     */
    public fun defaultDelegate(): X509TrustManager

    /**
     * Whether a delegate must be an `X509ExtendedTrustManager`: true on every JVM binding, where fronting a plain one
     * would drop SunJSSE's algorithm constraints and endpoint identification (spec §5.3).
     */
    public fun requiresExtendedDelegate(): Boolean

    /**
     * The path [delegate] verified for [chain] and [host], leaf first and anchor last (decision step 4, Android, and the
     * 3-arg overload's flow step 1); null when this binding has none to offer, or none for this delegate. A throw is a
     * decision step 4 failure.
     *
     * It must be the path that was verified, each certificate followed by its issuer and the root last, never the list the
     * server sent: revokt does not verify it again, and takes the last certificate for the root wherever it can
     * (`trust-managers.md` "What a delegate returns").
     */
    @Throws(CertificateException::class)
    public fun verifiedChain(
        delegate: X509TrustManager,
        chain: Array<X509Certificate>,
        host: String?,
    ): List<X509Certificate>?

    /**
     * The 3-arg overload's return where [verifiedChain] is null (spec §5.1 overload table): on the JVM the presented
     * chain; on Android over a plain delegate the path OkHttp's `BasicCertificateChainCleaner` builds, or a
     * `CertificateException` (`android.md`, `PlainDelegateChainTest`).
     */
    @Throws(CertificateException::class)
    public fun cleanedChain(
        delegate: X509TrustManager,
        chain: Array<X509Certificate>,
        host: String?,
    ): List<X509Certificate>

    /**
     * Whether [delegate] treats [hostname1] and [hostname2] under one trust configuration: `RevoktTrustManager`'s
     * `isSameTrustConfiguration` answer (spec §3; on the JVM the delegate's public method of that name, else true;
     * Android: `android.md`).
     */
    public fun isSameTrustConfiguration(
        delegate: X509TrustManager,
        hostname1: String?,
        hostname2: String?,
    ): Boolean

    /** Decision step 6's PKIX fallback (spec §5.1 "PKIX fallback contract"). */
    public fun pathBuilder(): PathBuilderFallback

    /** [delegate]'s trust anchors, `getAcceptedIssuers()`, from which the anchor snapshot is built (spec §5.1). */
    public fun anchors(delegate: X509TrustManager): List<X509Certificate>

    /**
     * The roots this platform ships as trusted, whatever the delegate trusts, or null when it does not say (the default),
     * read when an anchor snapshot is built for a policy with a condition or with a source of the log list. A policy's [DistrustCondition] reads the answer, for `root.isSystem`: on
     * null, and when this throws, it is evaluated both ways (spec §4.1 "Where a root comes from"). So does the Certificate
     * Transparency check, which excuses a root the user or the app added: on null, and when this throws, it excuses none
     * (§5.7).
     */
    public fun systemAnchors(): SystemAnchors? = null

    /**
     * The canonical form of a DER `Name` that two related certificates share, or null when there is none; by default
     * `X500Principal(nameDer).getName(CANONICAL)`, which is what SunJSSE's `X500Name.equals` compares. An override
     * changes which certificates are related, and an issuer it misclassifies is left to the PKIX fallback (spec §5.1
     * deferral rule, §10 residual 1).
     */
    public fun canonicalSubject(nameDer: ByteArray): String? = dev.revokt.canonicalSubject(nameDer)
}
