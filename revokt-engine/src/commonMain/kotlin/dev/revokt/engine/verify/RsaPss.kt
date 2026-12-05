// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.verify

import okio.ByteString
import okio.ByteString.Companion.decodeHex

/**
 * The only `id-RSASSA-PSS` signature `AlgorithmIdentifier`s revokt verifies, matched byte for byte as mozilla::pkix
 * (`pkixder.cpp` at Firefox `cac25a6`, lines 186 to 256) and webpki (rustls-pki-types' `alg_id::RSA_PSS_SHA256/384/512`,
 * compared whole in `signed_data.rs`) match them: SHA-256, SHA-384 or SHA-512 with NULL parameters, MGF1 on the same
 * hash, a salt of the hash's length and `trailerField` omitted for its DEFAULT 1. Spec §3 "`id-RSASSA-PSS`" (#158) and
 * x5u-chain.md's algorithm floor both read this table.
 */
internal object RsaPss {
    /** Each encoding, the whole TLV, to its hash's output length in bytes, which is also its salt length. */
    val ENCODINGS: Map<ByteString, Int> =
        mapOf(
            // SHA-256
            "304106092a864886f70d01010a3034a00f300d06096086480165030402010500a11c" +
                "301a06092a864886f70d010108300d06096086480165030402010500a203020120" to 32,
            // SHA-384
            "304106092a864886f70d01010a3034a00f300d06096086480165030402020500a11c" +
                "301a06092a864886f70d010108300d06096086480165030402020500a203020130" to 48,
            // SHA-512
            "304106092a864886f70d01010a3034a00f300d06096086480165030402030500a11c" +
                "301a06092a864886f70d010108300d06096086480165030402030500a203020140" to 64,
        ).mapKeys { it.key.decodeHex() }
}
