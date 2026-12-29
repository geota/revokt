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
import dev.revokt.engine.policy.HostName
import dev.revokt.engine.policy.KeyFacts
import dev.revokt.engine.policy.LeafFacts
import dev.revokt.engine.policy.RootFacts
import kotlin.jvm.JvmStatic

/**
 * Which certificates on a path are distrusted (spec §4.1 "Distrust conditions"), as a table over what a condition can ask:
 * the algorithm, the hash and the RSA length of a certificate's key, whether the certificate is an issuer, the dates of the
 * path's first certificate, whether the platform ships the path's root and the hash of that root's key, and the DNS name
 * that the TLS stack or the caller gives for the handshake.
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
     * Whether a certificate with the key [key] is distrusted on a path with this [leaf] and [root] to [host], which is host'
     * (spec §5.1) or null, over every value a fact can have that revokt cannot tell (spec §4.1 "Unknown values"),
     * `EC_UNNAMED` for any curve among them. [isIssuer] is always known.
     */
    internal fun distrusts(
        key: KeyFacts,
        isIssuer: Boolean,
        leaf: LeafFacts,
        root: RootFacts,
        host: String?,
    ): Answer =
        read(key, isIssuer, leaf, host) { axis ->
            if (axis.fact == Fact.IS_SYSTEM) {
                axis.tried(root.isSystem, axis::groupOf)
            } else {
                axis.tried(root.spkiSha256) { axis.groupOf(it.hex()) }
            }
        }

    /** Whether the first certificate of a path, [leaf] with the key [key], is distrusted under each root there can be, each taken alone. */
    internal fun distrustsUnderEveryRoot(
        key: KeyFacts,
        leaf: LeafFacts,
        host: String?,
    ): Boolean {
        fun groups(fact: Fact) = table.axes.find { it.fact == fact }?.all ?: 0..0
        return groups(Fact.IS_SYSTEM).all { system ->
            groups(Fact.ROOT_SPKI_SHA256).all { hash ->
                val answer =
                    read(key, isIssuer = false, leaf, host) { listOf(if (it.fact == Fact.IS_SYSTEM) system else hash) }
                answer != Answer.NONE
            }
        }
    }

    /** The answers over what is known of [key] and [leaf], and the groups [root] gives for an axis of the root's. */
    private fun read(
        key: KeyFacts,
        isIssuer: Boolean,
        leaf: LeafFacts,
        host: String?,
        root: (Axis) -> Iterable<Int>,
    ): Answer =
        table.read { axis ->
            when (axis.fact) {
                Fact.KEY -> {
                    key.algorithm?.let { read -> values(read).map { axis.groupOf(it.name) }.distinct() } ?: axis.all
                }

                Fact.IS_ISSUER -> {
                    listOf(axis.groupOf(isIssuer))
                }

                Fact.SPKI_SHA256 -> {
                    axis.tried(key.spkiSha256) { axis.groupOf(it.hex()) }
                }

                Fact.RSA_BITS -> {
                    when (key.algorithm) {
                        KeyAlgorithm.RSA -> axis.tried(key.rsaBits) { axis.groupOf(it.toLong()) }

                        null -> axis.all

                        // It has no such length, and parse() made sure that its answer is the same for any.
                        else -> listOf(0)
                    }
                }

                Fact.NOT_BEFORE -> {
                    axis.tried(leaf.notBefore, axis::groupOf)
                }

                Fact.LIFETIME_SECONDS -> {
                    axis.tried(leaf.lifetimeSeconds, axis::groupOf)
                }

                Fact.IS_SYSTEM, Fact.ROOT_SPKI_SHA256 -> {
                    root(axis)
                }

                Fact.HOST_DNS -> {
                    axis.tried(HostName.read(host), axis::groupOfHost)
                }
            }
        }

    /** The group of [value], or every group where it is not known. */
    private fun <T : Any> Axis.tried(
        value: T?,
        group: (T) -> Int,
    ): Iterable<Int> = if (value == null) all else listOf(group(value))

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
            val others = KeyAlgorithm.entries - KeyAlgorithm.RSA
            require(others.none { condition.table.changesWith(Fact.RSA_BITS, it.name) }) {
                "only an RSA key has a cert.rsaBits: write cert.key == \"RSA\" && before the comparison"
            }
            // Escaped, a text can grow: whatever toJson() writes, parse reads.
            require(condition.toJson().length <= MAX_BYTES) { TOO_LONG }
            return condition
        }

        /**
         * `revokt-cel`'s way in: the condition whose table holds [distrusts]' answers, or [IllegalArgumentException]
         * where [parse] would refuse it. [literals] has, by a fact's name, the values the expression compares it with: a
         * String in the fact's form, or a Long, a time in seconds since 1970; a bool fact the expression uses is a key too,
         * whatever its set. `distrusts` is asked about a value of each fact by its name; a hash or host the expression does
         * not name is "", and a bool that is no key is false. The literal `*.corp.example` stands for `corp.example` and
         * every name below it. It is also the value given for all of them that no name and no longer suffix among
         * [literals] covers.
         */
        @RevoktInternalApi
        public fun compiled(
            expression: String,
            literals: Map<String, Set<Any>>,
            distrusts: (values: Map<String, Any>) -> Boolean,
        ): DistrustCondition = parse(json(expression, FactTable.over(literals, distrusts)))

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
