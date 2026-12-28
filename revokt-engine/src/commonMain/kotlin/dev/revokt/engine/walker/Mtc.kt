// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.engine.parse.Oid
import dev.revokt.engine.parse.ParsedCertificate

/** `AlgorithmIdentifier { id-alg-mtcProof }` as DER, with no parameters (draft-ietf-plants-merkle-tree-certs §6.2). */
private val MTC_PROOF_ALGORITHM = byteArrayOf(0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43)

/**
 * Whether [p] is a Merkle Tree Certificate: its outer `signatureAlgorithm` and its TBS `signature` are both exactly
 * `id-alg-mtcProof` with no parameters. The server chooses both, so this says nothing without the anchor ([mtcPath]).
 */
internal fun isMtc(p: ParsedCertificate): Boolean =
    p.envelope.signatureAlgorithm
        .bytes(p.der)
        .contentEquals(MTC_PROOF_ALGORITHM) &&
        p.tbs.signature
            .bytes(p.tbsBytes)
            .contentEquals(MTC_PROOF_ALGORITHM)

/** Whether [p] is a Merkle Tree CA: it holds the extension exactly once, marked critical. Its value is not read. */
internal fun isMtcCa(p: ParsedCertificate): Boolean =
    p.tbs.extensions
        .filter { Oid.matches(p.tbsBytes, it.oid, Oid.MTC_CA_CONTENT) }
        .singleOrNull()
        ?.critical == true

/**
 * Whether the path [certs], leaf to anchor, is an MTC path (spec §5.1 step 3): a Merkle Tree Certificate directly under a
 * Merkle Tree CA. Both ends are asked, since the leaf alone is chosen by the server. Only for a path the platform or the
 * caller verified: revokt cannot verify the link, so a path it built itself never is one.
 */
internal fun mtcPath(certs: List<PathMatchCertificate?>): Boolean =
    certs.size == 2 && certs[0]?.isMtc == true && certs[1]?.isMtcCa == true
