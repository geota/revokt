// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * The algorithm of a certificate's public key, as a [DistrustCondition] names it (spec §4.1): `cert.key` is one of these
 * names. Read from the key itself, never from a signature algorithm. Growable.
 */
public enum class KeyAlgorithm {
    /** An RSA key, one restricted to RSASSA-PSS and one under another identifier that the JDK reads as RSA included. */
    RSA,

    /** An EC key on P-256 (secp256r1), named by its OID. */
    EC_P256,

    /** An EC key on P-384 (secp384r1), named by its OID. */
    EC_P384,

    /** An EC key on P-521 (secp521r1), named by its OID. */
    EC_P521,

    /** An EC key on another named curve. */
    EC_OTHER,

    /**
     * An EC key that does not name its curve: its parameters are written out in full, NULL or absent. It can be on any
     * curve, so a condition that is true for any `EC_*` name distrusts it.
     */
    EC_UNNAMED,

    /** An Ed25519 key. */
    ED25519,

    /** An Ed448 key. */
    ED448,

    /** An ML-DSA key of any parameter set. */
    ML_DSA,

    /** An SLH-DSA key of any parameter set. */
    SLH_DSA,

    /** A key of an algorithm revokt does not know. */
    UNKNOWN,
}
