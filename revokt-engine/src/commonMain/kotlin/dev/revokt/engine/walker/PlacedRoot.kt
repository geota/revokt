// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.verify.verifyClassified

/**
 * Whether [last], the last certificate of a path that the platform or the caller named, is the root the path ends at (spec
 * §4.2): one of [index]'s anchors by name and key, or a certificate that its own key signed, [der], as a root that only
 * this host's configuration trusts is. Any other may be an issuer whose own issuer was left out of the path, and that one
 * may be a dated root. Null is a certificate that cannot be read.
 */
internal fun placedAsRoot(
    last: PathMatchCertificate?,
    der: ByteArray,
    index: CandidateIndex,
    verifier: SignatureVerifier,
): Boolean {
    if (last == null) return false
    if (index.holdsRoot(last)) return true
    val parsed = CertificateParser.parse(der) as? CertificateParse.Parsed ?: return false
    val cert = index.cert(parsed.certificate)
    if (!cert.subjectRaw.contentEquals(cert.issuerRaw)) return false
    val checked = verifier.verifyClassified(cert.tbsSigAlg, cert.spki, cert.tbs, cert.sig)
    return checked.error == null && checked.result == VerifyResult.VERIFIED
}
