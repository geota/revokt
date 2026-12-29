// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.policy

import dev.revokt.engine.json.CanonicalJson
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.json.JsonValue

/**
 * The JSON of a compiled expression and its table (spec §4.1 "The compiled form", §4.3), for one [kind], as messages name it: its first member is
 * [format], its last [answers], and its axes are over [facts]. No two kinds share a member name of the two, so neither reads the
 * other's text.
 */
internal class CompiledForm(
    private val kind: String,
    private val format: String,
    private val answers: String,
    private val facts: List<Fact>,
) {
    private val members = setOf(format, "facts", "expression", "axes", answers)
    private val tooLong = "the $kind is over 16 KiB"

    /**
     * The expression and the table in [json], in any order of its members.
     *
     * @throws IllegalArgumentException for text over 16 KiB, as it is or as [write] writes it, and for any other text than this kind's of a format and facts version this
     * release reads.
     */
    fun read(json: String): Pair<String, FactTable> {
        // A UTF-16 unit is at least one byte, so a longer text is refused before it is encoded.
        require(json.length <= MAX_BYTES) { tooLong }
        val root =
            try {
                Json.parse(json.encodeToByteArray(throwOnInvalidSequence = true), MAX_BYTES.toLong())
            } catch (e: JsonParseException) {
                throw IllegalArgumentException("the $kind is not JSON of at most 16 KiB: ${e.message}", e)
            } catch (e: CharacterCodingException) {
                throw IllegalArgumentException("the $kind is not well-formed Unicode", e)
            }
        require(root is JsonObject && root.keys.toSet() == members) { "the $kind is not an object of exactly $members" }
        require(isInteger(root[format], FORMAT)) { "$format is not $FORMAT" }
        require(isInteger(root["facts"], FACTS)) { "facts is not $FACTS, the only version this release has" }
        val expression = requireNotNull(root["expression"] as? JsonString) { "expression is not a string" }.value
        val table = FactTable.parse(facts, root["axes"], root[answers], answers)
        // Escaped, a text can grow: whatever write() writes, read() reads.
        require(write(expression, table).length <= MAX_BYTES) { tooLong }
        return expression to table
    }

    /** One line of ASCII, always in the same order. */
    fun write(
        expression: String,
        table: FactTable,
    ): String {
        val quoted = CanonicalJson.write(JsonString(expression)).decodeToString()
        return """{"$format":$FORMAT,"facts":$FACTS,"expression":$quoted,""" +
            """"axes":${table.axesJson()},"$answers":"${table.answersHex()}"}"""
    }

    private fun isInteger(
        value: JsonValue?,
        expected: Long,
    ): Boolean = value is JsonInteger && value.toLongOrNull() == expected

    private companion object {
        const val FORMAT = 1L
        const val FACTS = 1L
        const val MAX_BYTES = 16 * 1024
    }
}
