// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * The first strict-DER clause a certificate fails (spec §5.1 decision step 3, §9.2 "Strict DER"), in declaration
 * order: on the evaluation's `DEBUG` line exactly when the path is `NOT_DER`. Growable.
 */
internal enum class DerClause {
    /** A TLV header is not a single-octet tag with a minimal definite length, or a universal type other than SEQUENCE and SET is constructed. */
    HEADER,

    /** A BOOLEAN is not one octet of `00` or `FF`. */
    BOOLEAN,

    /** An INTEGER is empty or has a redundant leading `00` or `FF` octet. */
    INTEGER,

    /** A BIT STRING's unused-bits octet is over 7, or not 0 when it is alone, or its padding bits are not zero; or the signature's or the key's BIT STRING has unused bits. */
    BIT_STRING,

    /**
     * An element X.509's DER grammar has no place for: bytes the parse ignored, a constructed unique id, a fourth element
     * in `Certificate`, an element after the version INTEGER in `[0]`, bytes after `Certificate`, or, in a certificate
     * the parser rejects, an `Extension` not tagged SEQUENCE or an `extnValue` not tagged OCTET STRING.
     */
    SHAPE,

    /** A validity time is not `YYMMDDHHMMSSZ` or `YYYYMMDDHHMMSSZ` with a valid date and time from 1970. */
    TIME,

    /** The outer `signatureAlgorithm` is not byte for byte the TBS `signature`. */
    ALGORITHM,

    /** The `subjectPublicKeyInfo` is not an AlgorithmIdentifier and a BIT STRING, or an RSA key is not a DER `RSAPublicKey`. */
    KEY,
}
