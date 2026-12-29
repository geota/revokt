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

/** The answer where the key's length, the leaf's times, the root's key and the host are not known. */
internal fun DistrustCondition.distrusts(
    key: KeyAlgorithm?,
    spkiSha256: ByteString?,
    isIssuer: Boolean,
    isSystem: Boolean?,
): Answer =
    distrusts(
        KeyFacts(key, spkiSha256) {
            null
        },
        isIssuer,
        LeafFacts.UNKNOWN,
        RootFacts(isSystem, null),
        host = null,
    )

/** Conditions over the host alone. */
@OptIn(RevoktInternalApi::class)
internal object HostTables {
    /** A condition with [literals], names and suffixes such as `*.corp.example`; [matches] gets one value of each group. */
    fun compiled(
        vararg literals: String,
        matches: (String) -> Boolean,
    ): DistrustCondition =
        DistrustCondition.compiled("x", mapOf("host.dns" to literals.toSet())) {
            matches(it.getValue("host.dns") as String)
        }

    /** A DNS name of [length] characters, from 194 to 253. */
    fun name(length: Int): String = "${"a".repeat(63)}.".repeat(3) + "b".repeat(length - 192)

    /** `dnsWithin`. */
    fun within(
        host: String,
        suffix: String,
    ): Boolean = host == suffix || host.endsWith(".$suffix")
}
