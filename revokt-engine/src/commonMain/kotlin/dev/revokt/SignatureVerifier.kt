// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * The signature seam revokt verifies everything through (spec §3, "Verifier contract"): the links of a certificate path,
 * the signatures of Certificate Transparency logs (§5.7), Mozilla's signature of a Remote Settings collection and the
 * chain of its signer (§7.1), and the proofs of a CRLSet's CRX (crlset.md). One that knows only the algorithms of
 * server certificates can stop the data from updating.
 *
 * An implementation classifies by its startup probe: an OID in [unsupportedOids] (the signature, key or curve OID) is
 * [VerifyResult.UNSUPPORTED]; any other failure is [VerifyResult.INVALID]. A throw from [verify] counts as `INVALID`,
 * short of a fatal error, which propagates (§5.5): the walk records a `Finding.VerifierError` (§5.1, §3), an SCT is not judged, with the same finding, and signed data is
 * refused. The engine never hands it a non-X.509 encoding of a key or an algorithm.
 *
 * It is called from handshake threads and from the loader at the same time, so it must be thread-safe. It must not modify
 * its arguments: the engine passes a certificate's own arrays, shared by every handshake on the anchor snapshot, without
 * copying them.
 */
public interface SignatureVerifier {
    /**
     * Verifies [signature] over [message], the exact signed bytes, whatever they are: a certificate's TBS, what a log
     * signed for an SCT, or a signed file with its prefix. [spki] is the signer's `SubjectPublicKeyInfo` TLV. [sigAlg] is
     * the `AlgorithmIdentifier` TLV: for a certificate the one in its signed TBS, else the one revokt expects there.
     */
    public fun verify(
        sigAlg: ByteArray,
        spki: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): VerifyResult

    /** The startup probe over the signature, key and curve OID tables: dotted OIDs this verifier cannot verify. */
    public fun unsupportedOids(): Set<String>
}
