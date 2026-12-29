// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.policy.Answer
import dev.revokt.engine.policy.KeyFacts
import dev.revokt.engine.policy.LeafFacts
import dev.revokt.engine.policy.RootFacts
import okio.ByteString

/** A condition over a key's algorithm, [hashes] and the two bools, which [matches] gets in that order, null for another hash. */
@OptIn(RevoktInternalApi::class)
internal fun compiledCondition(
    hashes: Set<String> = emptySet(),
    expression: String = "x",
    matches: (KeyAlgorithm, String?, Boolean, Boolean) -> Boolean,
): DistrustCondition =
    DistrustCondition.compiled(expression, BOOLS + mapOf("cert.key" to setOf("RSA"), "cert.spkiSha256" to hashes)) {
        matches(
            KeyAlgorithm.valueOf(it.getValue("cert.key") as String),
            (it.getValue("cert.spkiSha256") as String).ifEmpty { null },
            it.getValue("cert.isIssuer") as Boolean,
            it.getValue("root.isSystem") as Boolean,
        )
    }

/** Both bool facts, for an expression that uses them. */
internal val BOOLS: Map<String, Set<Any>> = mapOf("cert.isIssuer" to emptySet(), "root.isSystem" to emptySet())

/** The answer where the key's length, the leaf's times and the root's key are not known. */
internal fun DistrustCondition.distrusts(
    key: KeyAlgorithm?,
    spkiSha256: ByteString?,
    isIssuer: Boolean,
    isSystem: Boolean?,
): Answer = distrusts(KeyFacts(key, spkiSha256) { null }, isIssuer, LeafFacts.UNKNOWN, RootFacts(isSystem, null))
