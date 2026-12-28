// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.json.CanonicalJson
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.json.JsonValue
import kotlin.jvm.JvmStatic

/**
 * Which keys on a certificate path are distrusted (spec §4.1 "Distrust conditions"), as a table over the algorithm of a
 * certificate's key, whether the certificate is an issuer, and whether the platform ships the path's root.
 *
 * A condition is written in CEL and compiled by `RevoktCel.compile` of the `revokt-cel` artifact, which an app needs in
 * its tests only: the app holds the text [toJson] wrote and reads it with [parse]. Two conditions are equal when their
 * tables are, whatever their expressions. Immutable.
 */
public class DistrustCondition private constructor(
    private val expression: String,
    private val table: Map<KeyAlgorithm, Set<Position>>,
) {
    /** [table] with `EC_UNNAMED` distrusted wherever any `EC_*` name is (spec §4.1 "Uncertain facts"). */
    private val effective: Map<KeyAlgorithm, Set<Position>> =
        table + (KeyAlgorithm.EC_UNNAMED to EC.flatMap { table[it].orEmpty() }.toSet())

    /** One line of ASCII JSON, always in the same order, that [parse] reads back to an equal condition. */
    public fun toJson(): String = json(expression, table)

    /**
     * Whether a certificate with a key of algorithm [key] is distrusted: as an issuer or as the leaf, under a root the
     * platform ships or not, or where the platform does not say ([isSystem] null), under either.
     */
    internal fun distrusts(
        key: KeyAlgorithm,
        isIssuer: Boolean,
        isSystem: Boolean?,
    ): Boolean =
        effective[key].orEmpty().any { it.isIssuer == isIssuer && (isSystem == null || it.isSystem == isSystem) }

    /** Whether [distrusts] is true for any algorithm: whether a key that cannot be read could be a distrusted one. */
    internal fun distrustsAny(
        isIssuer: Boolean,
        isSystem: Boolean?,
    ): Boolean = KeyAlgorithm.entries.any { distrusts(it, isIssuer, isSystem) }

    override fun equals(other: Any?): Boolean = other is DistrustCondition && table == other.table

    override fun hashCode(): Int = table.hashCode()

    override fun toString(): String = "DistrustCondition($expression)"

    /** A certificate's place on the path and its root's origin, by the names of the compiled form, in its order. */
    private enum class Position(
        val isIssuer: Boolean,
        val isSystem: Boolean,
    ) {
        LEAF_SYSTEM(isIssuer = false, isSystem = true),
        LEAF_ADDED(isIssuer = false, isSystem = false),
        ISSUER_SYSTEM(isIssuer = true, isSystem = true),
        ISSUER_ADDED(isIssuer = true, isSystem = false),
    }

    public companion object {
        private const val FORMAT = 1L
        private const val FACTS = 1L
        private const val MAX_BYTES = 16 * 1024
        private val MEMBERS = setOf("conditionFormat", "facts", "expression", "distrusts")
        private val EC =
            listOf(
                KeyAlgorithm.EC_P256,
                KeyAlgorithm.EC_P384,
                KeyAlgorithm.EC_P521,
                KeyAlgorithm.EC_OTHER,
                KeyAlgorithm.EC_UNNAMED,
            )

        /**
         * The condition in [json], a text [toJson] wrote.
         *
         * @throws IllegalArgumentException for text over 16 KiB, text that is not a compiled condition of a format and
         * facts version this release reads, and a condition that distrusts no key or every key.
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
            val condition = DistrustCondition(expression, table(root["distrusts"]))
            val answers = KeyAlgorithm.entries.map { condition.effective[it].orEmpty().size }
            require(answers.any { it > 0 }) { "the condition distrusts no key" }
            require(answers.any { it < Position.entries.size }) { "the condition distrusts every key" }
            // Escaped, a text can grow: whatever toJson() writes, parse reads.
            require(condition.toJson().length <= MAX_BYTES) { TOO_LONG }
            return condition
        }

        /**
         * `revokt-cel`'s way in: the condition whose table holds [distrusts]' answer for every input, or
         * [IllegalArgumentException] where [parse] would refuse it.
         */
        @RevoktInternalApi
        public fun compiled(
            expression: String,
            distrusts: (key: KeyAlgorithm, isIssuer: Boolean, isSystem: Boolean) -> Boolean,
        ): DistrustCondition =
            parse(
                json(
                    expression,
                    KeyAlgorithm.entries.associateWith { key ->
                        Position.entries.filter { distrusts(key, it.isIssuer, it.isSystem) }.toSet()
                    },
                ),
            )

        private const val TOO_LONG = "the condition is over 16 KiB"

        private fun isInteger(
            value: JsonValue?,
            expected: Long,
        ): Boolean = value is JsonInteger && value.toLongOrNull() == expected

        private fun table(distrusts: JsonValue?): Map<KeyAlgorithm, Set<Position>> {
            require(distrusts is JsonObject) { "distrusts is not an object" }
            return distrusts.keys.associate { name ->
                val key =
                    requireNotNull(
                        KeyAlgorithm.entries.find { it.name == name },
                    ) { "distrusts names an unknown algorithm" }
                val names = distrusts[name]
                require(names is JsonArray && names.size > 0) { "distrusts.$key is not an array of positions" }
                val positions =
                    names.items.map { item ->
                        requireNotNull(Position.entries.find { it.name == (item as? JsonString)?.value }) {
                            "distrusts.$key names an unknown position"
                        }
                    }
                require(positions.toSet().size == positions.size) { "distrusts.$key repeats a position" }
                key to positions.toSet()
            }
        }

        private fun json(
            expression: String,
            table: Map<KeyAlgorithm, Set<Position>>,
        ): String {
            val rows =
                KeyAlgorithm.entries.filter { table[it].orEmpty().isNotEmpty() }.joinToString(",") { key ->
                    val positions = Position.entries.filter { it in table.getValue(key) }
                    "\"$key\":" + positions.joinToString(",", "[", "]") { "\"$it\"" }
                }
            val quoted = CanonicalJson.write(JsonString(expression)).decodeToString()
            return """{"conditionFormat":$FORMAT,"facts":$FACTS,"expression":$quoted,"distrusts":{$rows}}"""
        }
    }
}
