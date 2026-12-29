// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.Finding
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.verify.verifyClassified

/**
 * A path that the platform or the caller named, leaf first: its [certs], null where one could not be read. [placed] is worked
 * out when a condition (spec §4.1), the distrust dates (§4.2) or a compiled exemption (§4.3) first asks, and once.
 */
internal class NamedPath(
    private val certs: List<ParsedCertificate?>,
    private val index: CandidateIndex,
    private val verifier: SignatureVerifier,
) {
    /** What the verifier threw while [placed] was worked out; null before anybody asked. */
    var error: Finding.VerifierError? = null
        private set

    /**
     * Whether the last certificate is the root the path ends at (spec §4.2 "A full test"): one of [index]'s anchors by name
     * and key, with nothing verified, or, as a root that only this host's configuration trusts is, a certificate that its
     * own key signed at the end of a path whose every link verifies. A trust manager that returns the list the server sent
     * has such links only as far as the server's chain goes. Any other last certificate may be an issuer whose own issuer
     * was left out, and that one may be a dated root, or one a condition distrusts. It costs at most one verification for
     * each certificate, and ends at the first that fails; a verifier that throws has verified nothing.
     */
    val placed: Boolean by lazy(LazyThreadSafetyMode.NONE) {
        certs.last()?.let { endsAt(index.cert(it)) } == true
    }

    private fun endsAt(last: Cert): Boolean =
        index.holdsRoot(last) || (last.selfIssued() && signed(last, last) && linked())

    /** Whether every certificate was read, and each signed the one before it. */
    private fun linked(): Boolean {
        val read = certs.filterNotNull().map(index::cert)
        return read.size == certs.size && read.zipWithNext().all { (child, issuer) -> signed(child, issuer) }
    }

    /** Whether [issuer]'s key signed [child]. */
    private fun signed(
        child: Cert,
        issuer: Cert,
    ): Boolean {
        val classified = verifier.verifyClassified(child.tbsSigAlg, issuer.spki, child.tbs, child.sig)
        classified.error?.let { error = Finding.VerifierError.of(child.tbsSigOid, it) }
        return classified.result == VerifyResult.VERIFIED
    }
}

/** Whether subject and issuer are one name, by their bytes or, as the walker chains names (spec §6), in canonical form. */
private fun Cert.selfIssued(): Boolean =
    subjectRaw.contentEquals(issuerRaw) || (canonicalSubject != null && canonicalSubject == canonicalIssuer)
