// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import java.security.cert.CertPathValidator
import java.security.cert.PKIXBuilderParameters
import java.security.cert.PKIXRevocationChecker
import java.security.cert.TrustAnchor
import java.security.cert.X509CertSelector
import java.security.cert.X509Certificate
import javax.net.ssl.CertPathTrustManagerParameters
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

// The Kotlin of docs/guide/private-ca.md: PrivateCaGuideTest compares each region with the guide's block, and runs it.

// region delegate
// val company = askingTheCa(privateRoot)
// revokt.sslContext(company), or with OkHttp: OkHttpClient.Builder().revokt(revokt, company)
fun askingTheCa(
    privateRoot: X509Certificate,
    options: Set<PKIXRevocationChecker.Option> = emptySet(),
): X509TrustManager {
    val checker = CertPathValidator.getInstance("PKIX").revocationChecker as PKIXRevocationChecker
    checker.options = options + PKIXRevocationChecker.Option.NO_FALLBACK // OCSP only, no CRLs
    val parameters = PKIXBuilderParameters(setOf(TrustAnchor(privateRoot, null)), X509CertSelector())
    parameters.addCertPathChecker(checker)
    val factory = TrustManagerFactory.getInstance("PKIX")
    factory.init(CertPathTrustManagerParameters(parameters))
    return factory.trustManagers.single() as X509TrustManager
}
// endregion delegate
