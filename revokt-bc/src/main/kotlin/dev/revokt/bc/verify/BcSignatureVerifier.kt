// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.bc.verify

import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.verify.JcaSignatureVerifier
import org.bouncycastle.jce.provider.BouncyCastleProvider

/**
 * The BouncyCastle [SignatureVerifier] (spec §3 module table, `revokt-bc`): [JcaSignatureVerifier]'s OID tables, startup
 * probe and classification (spec §3 "Verifier contract", "From OID to JCA service", the PSS rules and the ECDSA range
 * check) over a bcprov provider of its own, so ML-DSA, the SLH-DSA sets, the composite OIDs BouncyCastle registers and
 * the brainpool curves verify on a JDK whose providers lack them.
 *
 * The provider is a private instance, never installed with `Security.addProvider`, so building a verifier changes no
 * other code's JCA lookups. Everything else is [JcaSignatureVerifier]'s, unchanged: an OID in [unsupportedOids] is
 * `UNSUPPORTED`, any `GeneralSecurityException` on a supported OID is `INVALID`, and a `RuntimeException` from
 * BouncyCastle propagates wrapped in a `ProviderException`, which the engine records as `INVALID` plus
 * `Finding.VerifierError` (spec §5.1). The probe runs once, at construction, and each instance has its own key cache.
 */
public class BcSignatureVerifier : SignatureVerifier {
    private val delegate = JcaSignatureVerifier(BouncyCastleProvider())

    override fun verify(
        sigAlg: ByteArray,
        spki: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): VerifyResult = delegate.verify(sigAlg, spki, message, signature)

    override fun unsupportedOids(): Set<String> = delegate.unsupportedOids()
}
