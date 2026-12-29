// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.json.CanonicalJson
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.json.JsonValue
import dev.revokt.engine.policy.Answer
import dev.revokt.engine.policy.Axis
import dev.revokt.engine.policy.Fact
import dev.revokt.engine.policy.FactTable
import okio.ByteString
import kotlin.jvm.JvmStatic

/**
 * Which certificates on a path are distrusted (spec §4.1 "Distrust conditions"), as a table over what a condition can ask:
 * the algorithm and the hash of a certificate's key, whether the certificate is an issuer, and whether the platform ships
 * the path's root.
 *
 * A condition is written in CEL and compiled by `RevoktCel.compile` of the `revokt-cel` artifact, which an app needs in
 * its tests only: the app holds the text [toJson] wrote and reads it with [parse]. Two conditions are equal when their
 * tables are, whatever their expressions. Immutable.
 */
public class DistrustCondition private constructor(
    private val expression: String,
    private val table: FactTable,
) {
    /** One line of ASCII JSON, always in the same order, that [parse] reads back to an equal condition. */
    public fun toJson(): String = json(expression, table)

    /**
     * Whether a certificate is distrusted, over every value a fact can have that revokt cannot tell (spec §4.1 "Unknown
     * values"): its key's algorithm [key], null for any, and `EC_UNNAMED` for any curve; the SHA-256 of its key
     * [spkiSha256], null for any; and whether the platform ships the root, [isSystem], null for either. [isIssuer] is
     * always known.
     */
    internal fun distrusts(
        key: KeyAlgorithm?,
        spkiSha256: ByteString?,
        isIssuer: Boolean,
        isSystem: Boolean?,
    ): Answer =
        table.read { axis ->
            when (axis.fact) {
                Fact.KEY -> if (key == null) axis.all else values(key).map { axis.groupOf(it.name) }.distinct()
                Fact.IS_ISSUER -> listOf(axis.groupOf(isIssuer))
                Fact.IS_SYSTEM -> if (isSystem == null) axis.all else listOf(axis.groupOf(isSystem))
                Fact.SPKI_SHA256 -> if (spkiSha256 == null) axis.all else listOf(axis.groupOf(spkiSha256.hex()))
            }
        }

    /** Whether a certificate of which only its position [isIssuer] is known could be a distrusted one. */
    internal fun distrustsAny(
        isIssuer: Boolean,
        isSystem: Boolean?,
    ): Boolean = distrusts(key = null, spkiSha256 = null, isIssuer, isSystem) != Answer.NONE

    override fun equals(other: Any?): Boolean = other is DistrustCondition && table == other.table

    override fun hashCode(): Int = table.hashCode()

    override fun toString(): String = "DistrustCondition($expression)"

    public companion object {
        private const val FORMAT = 1L
        private const val FACTS = 1L
        private const val MAX_BYTES = 16 * 1024
        private val MEMBERS = setOf("conditionFormat", "facts", "expression", "axes", "distrusts")
        private val EC =
            listOf(
                KeyAlgorithm.EC_P256,
                KeyAlgorithm.EC_P384,
                KeyAlgorithm.EC_P521,
                KeyAlgorithm.EC_OTHER,
                KeyAlgorithm.EC_UNNAMED,
            )

        /** The algorithms a key read as [key] can have. */
        private fun values(key: KeyAlgorithm): List<KeyAlgorithm> =
            if (key == KeyAlgorithm.EC_UNNAMED) EC else listOf(key)

        /**
         * The condition in [json], a text [toJson] wrote.
         *
         * @throws IllegalArgumentException for text over 16 KiB, text that is not a compiled condition of a format and
         * facts version this release reads, and a condition that distrusts nothing or everything.
         */
        @JvmStatic
        public fun parse(json: String): DistrustCondition {
            // A UTF-16 unit is at least one byte, so a longer text is refused before it is encoded.
            require(json.length <= MAX_BYTES) { TOO_LONG }
            val root =
                try {
                    Json.parse(json.encodeToByteArray(throwOnInvalidSequence = true), MAX_BYTES.toLong())
                } catch (e: JsonParseException) {
                    throw IllegalArgumentException("the condition is not JSON of at most 16 KiB: ${e.message}", e)
                } catch (e: CharacterCodingException) {
                    throw IllegalArgumentException("the condition is not well-formed Unicode", e)
                }
            require(root is JsonObject && root.keys.toSet() == MEMBERS) {
                "the condition is not an object of exactly $MEMBERS"
            }
            require(isInteger(root["conditionFormat"], FORMAT)) { "conditionFormat is not $FORMAT" }
            require(isInteger(root["facts"], FACTS)) { "facts is not $FACTS, the only version this release has" }
            val expression = requireNotNull(root["expression"] as? JsonString) { "expression is not a string" }.value
            val condition = DistrustCondition(expression, FactTable.parse(root["axes"], root["distrusts"], "distrusts"))
            val answers = KeyAlgorithm.entries.associateWith(condition::everywhere)
            require(answers.values.any { it != Answer.NONE }) { "the condition distrusts nothing" }
            // An unnamed curve can be any, so it is distrusted wherever every other key is.
            require((answers - KeyAlgorithm.EC_UNNAMED).values.any { it != Answer.ALL }) {
                "the condition distrusts everything"
            }
            // Escaped, a text can grow: whatever toJson() writes, parse reads.
            require(condition.toJson().length <= MAX_BYTES) { TOO_LONG }
            return condition
        }

        /**
         * `revokt-cel`'s way in: the condition whose table holds [distrusts]' answers, or [IllegalArgumentException]
         * where [parse] would refuse it. [spkiSha256s] are the key hashes the expression names, each 64 lowercase hex
         * digits; `distrusts` is asked about each, and with null about every other key.
         */
        @RevoktInternalApi
        public fun compiled(
            expression: String,
            spkiSha256s: Set<String> = emptySet(),
            distrusts: (key: KeyAlgorithm, spkiSha256: String?, isIssuer: Boolean, isSystem: Boolean) -> Boolean,
        ): DistrustCondition {
            val keys = KeyAlgorithm.entries
            val hashes = spkiSha256s.sorted()
            val flags = listOf(false, true)
            val axes =
                listOf(
                    // The last algorithm, UNKNOWN, is the group no name lists.
                    Axis(Fact.KEY, keys.dropLast(1).map { listOf(it.name) }),
                    Axis(Fact.IS_ISSUER),
                    Axis(Fact.IS_SYSTEM),
                    Axis(Fact.SPKI_SHA256, hashes.map(::listOf)),
                )
            FactTable.requireSize(axes)
            val answers =
                keys.flatMap { key ->
                    flags.flatMap { issuer ->
                        flags.flatMap { system -> (hashes + null).map { distrusts(key, it, issuer, system) } }
                    }
                }
            return parse(json(expression, FactTable(axes, answers.toBooleanArray()).smallest()))
        }

        private const val TOO_LONG = "the condition is over 16 KiB"

        private fun isInteger(
            value: JsonValue?,
            expected: Long,
        ): Boolean = value is JsonInteger && value.toLongOrNull() == expected

        private fun json(
            expression: String,
            table: FactTable,
        ): String {
            val quoted = CanonicalJson.write(JsonString(expression)).decodeToString()
            return """{"conditionFormat":$FORMAT,"facts":$FACTS,"expression":$quoted,""" +
                """"axes":${table.axesJson()},"distrusts":"${table.answersHex()}"}"""
        }
    }

    /** The answers for exactly the algorithm [key], over every value of the other facts. */
    private fun everywhere(key: KeyAlgorithm): Answer =
        table.read { axis -> if (axis.fact == Fact.KEY) listOf(axis.groupOf(key.name)) else axis.all }
}
