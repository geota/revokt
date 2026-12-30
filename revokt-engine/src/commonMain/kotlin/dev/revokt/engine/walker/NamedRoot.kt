// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.Finding
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.verify.verifyClassified

/**
 * The last [certificate] of a path that the platform or the caller named, null when it could not be read. [placed] is worked
 * out when a condition (spec §4.1), the distrust dates (§4.2) or a compiled exemption (§4.3) first asks, and once.
 */
internal class NamedRoot(
    private val certificate: ParsedCertificate?,
    private val index: CandidateIndex,
    private val verifier: SignatureVerifier,
) {
    /** What the verifier threw while [placed] was worked out; null before anybody asked. */
    var error: Finding.VerifierError? = null
        private set

    /**
     * Whether it is the root the path ends at (spec §4.2 "A full test"): one of [index]'s anchors by name and key, or a
     * certificate that its own key signed, as a root that only this host's configuration trusts is. Any other may be an
     * issuer whose own issuer was left out of the path, and that one may be a dated root, or one a condition distrusts. A
     * verifier that throws has verified nothing. The path itself is trusted, not verified (`trust-managers.md` "What a
     * delegate returns").
     */
    val placed: Boolean by lazy(LazyThreadSafetyMode.NONE) {
        certificate?.let { isRoot(index.cert(it)) } == true
    }

    private fun isRoot(cert: Cert): Boolean = index.holdsRoot(cert) || (cert.selfIssued() && signedItself(cert))

    private fun signedItself(cert: Cert): Boolean {
        val classified = verifier.verifyClassified(cert.tbsSigAlg, cert.spki, cert.tbs, cert.sig)
        classified.error?.let { error = Finding.VerifierError.of(cert.tbsSigOid, it) }
        return classified.result == VerifyResult.VERIFIED
    }
}

/** Whether subject and issuer are one name, by their bytes or, as the walker chains names (spec §6), in canonical form. */
private fun Cert.selfIssued(): Boolean =
    subjectRaw.contentEquals(issuerRaw) || (canonicalSubject != null && canonicalSubject == canonicalIssuer)
