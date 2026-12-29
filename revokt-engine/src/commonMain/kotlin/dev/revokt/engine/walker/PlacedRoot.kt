// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.verify.verifyClassified

/**
 * Whether [certificate], the last certificate of a path that the platform or the caller named, is the root the path ends at (spec
 * §4.2): one of [index]'s anchors by name and key, or a certificate that its own key signed, as a root that only
 * this host's configuration trusts is. Any other may be an issuer whose own issuer was left out of the path, and that one
 * may be a dated root, or one a condition distrusts (§4.1), and so may one that could not be read, null here. A verifier that throws has verified nothing.
 */
internal fun placedAsRoot(
    certificate: ParsedCertificate?,
    index: CandidateIndex,
    verifier: SignatureVerifier,
): Boolean {
    val cert = index.cert(certificate ?: return false)
    if (index.holdsRoot(cert)) return true
    if (!cert.selfIssued()) return false
    return verifier.verifyClassified(cert.tbsSigAlg, cert.spki, cert.tbs, cert.sig).result == VerifyResult.VERIFIED
}

/** Whether subject and issuer are one name, by their bytes or, as the walker chains names (spec §6), in canonical form. */
private fun Cert.selfIssued(): Boolean =
    subjectRaw.contentEquals(issuerRaw) || (canonicalSubject != null && canonicalSubject == canonicalIssuer)
