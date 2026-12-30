// SPDX-FileCopyrightText: 2016 Square, Inc.
// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from OkHttp's okhttp3/internal/tls/BasicCertificateChainCleaner.kt and BasicTrustRootIndex.kt
// (github.com/square/okhttp, tag parent-5.5.1), whose header reads:
//
//   Copyright (C) 2016 Square, Inc.
//
//   Licensed under the Apache License, Version 2.0 (the "License");
//   you may not use this file except in compliance with the License.
//   You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//
//   Unless required by applicable law or agreed to in writing, software
//   distributed under the License is distributed on an "AS IS" BASIS,
//   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//   See the License for the specific language governing permissions and
//   limitations under the License.
//
// Modified by revokt contributors, 2026: ported to one internal class; SSLPeerUnverifiedException thrown as
// CertificateException with the same message; an empty chain is a CertificateException; the unused host argument
// dropped; the labelled continue written as return@repeat; the self-signature of a trusted certificate tested without its
// basic constraints.

package dev.revokt.android

import java.security.GeneralSecurityException
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.ArrayDeque
import java.util.Deque
import javax.security.auth.x500.X500Principal

/**
 * The path OkHttp's `BasicCertificateChainCleaner(BasicTrustRootIndex(anchors)).clean(chain, host)` returns as of OkHttp
 * 5, with its basic-constraints check (spec `android.md` "Over a plain delegate", DECISIONS B45): a port of
 * `okhttp3/internal/tls/BasicCertificateChainCleaner.kt` and `BasicTrustRootIndex.kt` at tag `parent-5.5.1`, Copyright
 * 2016 Square, Inc., Apache-2.0. OkHttp's class "includes code from Conscrypt's TrustManagerImpl and
 * TrustedCertificateIndex" (its KDoc), and so does this one. It differs from OkHttp 4.12's only in that check: a signer
 * whose `basicConstraints` is below the number of intermediates beneath it is not followed, so a presented end-entity
 * certificate never signs the leaf into the path. The changes from OkHttp: the cleaner's `SSLPeerUnverifiedException`
 * is a [CertificateException] (with the same message), an empty chain is one too (OkHttp's `removeFirst()` throws
 * `NoSuchElementException`), and the unused host argument is dropped. And a self-signed anchor ends the path whatever its
 * `basicConstraints` are, as in OkHttp 4.12: OkHttp 5 tests them against the path, and where they are too low appends the
 * same root until it throws (B322). As in OkHttp, the path is this class's own and may not be the one the delegate accepted
 * the chain by: no date is looked at here, for one, and the delegate names no path to compare it with. `PlainDelegateChainTest` runs it against OkHttp 5.5.1's and 4.12's own classes.
 *
 * Starting from the leaf, each step takes an anchor that signed the last certificate, by issuer name and signature, and
 * appends it unless the chain is that one anchor; a self-signed anchor ends the path. Without one, it takes the first
 * remaining presented certificate that signed the last certificate (issuer DN equal to its subject DN, its
 * `basicConstraints` at least the intermediates beneath it, and the signature verifying). A path that met an anchor
 * ends when no presented certificate continues it; one that met none throws. At most [MAX_SIGNERS] steps run.
 */
internal class BasicChainCleaner(
    anchors: List<X509Certificate>,
) {
    /** `BasicTrustRootIndex`: the anchors by subject, each set in the anchors' order, duplicates (by `equals`) once. */
    private val subjectToCaCerts: Map<X500Principal, Set<X509Certificate>> =
        LinkedHashMap<X500Principal, MutableSet<X509Certificate>>().apply {
            for (caCert in anchors) getOrPut(caCert.subjectX500Principal) { LinkedHashSet() }.add(caCert)
        }

    /** `BasicCertificateChainCleaner.clean`; its labelled `continue` is `return@repeat` here. */
    @Throws(CertificateException::class)
    fun clean(chain: List<X509Certificate>): List<X509Certificate> {
        if (chain.isEmpty()) fail("Certificate chain is empty")
        val queue: Deque<X509Certificate> = ArrayDeque(chain)
        val result = mutableListOf<X509Certificate>()
        result.add(queue.removeFirst())
        var foundTrustedCertificate = false

        repeat(MAX_SIGNERS) {
            val toVerify = result[result.size - 1]

            // If this cert has been signed by a trusted cert, use that. Add the trusted certificate to the end of the
            // chain unless it's already present (the first certificate in the chain is itself a trusted CA).
            val trustedCert = findByIssuerAndSignature(toVerify)
            if (trustedCert != null) {
                if (result.size > 1 || toVerify != trustedCert) {
                    result.add(trustedCert)
                }
                if (verifySignature(trustedCert, trustedCert, ANY_CONSTRAINTS)) {
                    return result // The self-signed cert is a root. We're done.
                }
                foundTrustedCertificate = true
                return@repeat
            }

            // Search for the certificate in the chain that signed this certificate. This is typically the next element
            // in the chain, but it could be any element.
            val i = queue.iterator()
            while (i.hasNext()) {
                val signingCert = i.next()
                if (verifySignature(toVerify, signingCert, result.size - 1)) {
                    i.remove()
                    result.add(signingCert)
                    return@repeat
                }
            }

            // We've reached the end of the chain. If any cert in the chain is trusted, we're done.
            if (foundTrustedCertificate) {
                return result
            }

            // The last link isn't trusted. Fail.
            fail("Failed to find a trusted cert that signed $toVerify")
        }

        fail("Certificate chain too long: $result")
    }

    /** `BasicTrustRootIndex.findByIssuerAndSignature`: the first anchor under [cert]'s issuer whose key verifies it. */
    private fun findByIssuerAndSignature(cert: X509Certificate): X509Certificate? {
        val issuer = cert.issuerX500Principal
        val subjectCaCerts = subjectToCaCerts[issuer] ?: return null
        return subjectCaCerts.firstOrNull {
            try {
                cert.verify(it.publicKey)
                true
            } catch (
                // OkHttp catches every Exception here.
                @Suppress("TooGenericExceptionCaught", "SwallowedException") e: Exception,
            ) {
                false
            }
        }
    }

    /**
     * `verifySignature`: [toVerify]'s issuer DN equals [signingCert]'s subject DN, [signingCert] may have
     * [minIntermediates] intermediates beneath it (its `basicConstraints`, -1 for an end entity; [minIntermediates] is
     * [ANY_CONSTRAINTS] for an anchor's own signature), and its key verifies [toVerify].
     */
    @Suppress("DEPRECATION") // getIssuerDN and getSubjectDN, as OkHttp 5.5.1 still compares them.
    private fun verifySignature(
        toVerify: X509Certificate,
        signingCert: X509Certificate,
        minIntermediates: Int,
    ): Boolean {
        if (toVerify.issuerDN != signingCert.subjectDN) {
            return false
        }
        if (signingCert.basicConstraints < minIntermediates) {
            return false // The signer can't have this many intermediates beneath it.
        }
        return try {
            toVerify.verify(signingCert.publicKey)
            true
        } catch (
            // OkHttp catches GeneralSecurityException only: anything else propagates.
            @Suppress("SwallowedException") verifyFailed: GeneralSecurityException,
        ) {
            false
        }
    }

    /** OkHttp's `SSLPeerUnverifiedException`, as a [CertificateException] with the same message. */
    private fun fail(message: String): Nothing = throw CertificateException(message)

    private companion object {
        /** OkHttp's `MAX_SIGNERS`. */
        const val MAX_SIGNERS = 9

        /** The lowest `basicConstraints` there is, an end entity's. */
        const val ANY_CONSTRAINTS = -1
    }
}
