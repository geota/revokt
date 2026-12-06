// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.json

/**
 * Spec §9 "canonical JSON against `canonical_json`" and §9.1's target "JSON and canonical JSON (differential against
 * `canonical_json`)": revokt's answer for one input against `canonical_json` 0.7.0's, the one comparison both the
 * recorded goldens ([CanonicalJsonOracleTest]) and the in-process fuzz target (#100, `JsonDifferentialFuzzTest` in
 * jvmOracle) make. Where the oracle accepts, revokt writes the same bytes; where it rejects, revokt rejects. The test
 * plan declares three differences, and [compare] admits no other:
 * - an object with a duplicated key, whose last member serde_json keeps and revokt rejects (spec §7.1): admitted only
 *   when [ReferenceDuplicateScan], which shares no code with revokt's parser, finds two members of one object with the
 *   same name after unescaping, so a duplicate that revokt only claims is a finding;
 * - a non-integer number `canonical_json` accepts, which revokt refuses to serialise (#227);
 * - a non-integer number both refuse, `canonical_json` with "number out of range" (any other oracle error beside a
 *   non-integer number would hide a parser difference behind it, #254 review).
 *
 * revokt parses without the input cap (`RevoktLimits.MAX_JSON_BYTES`): the cap is the caller's bound, applied before
 * the first byte is read, and [JsonFuzzTest] already holds the capped parse to it, so the parser itself is compared on
 * every input, the ones over the cap included.
 */
internal object CanonicalJsonDifferential {
    /**
     * `canonical_json`'s answer for one input: [canonical], the canonical JSON when it accepts, or [error], its message
     * when it rejects (`ERR`). A caught panic (`PANIC`) is [panicked], with its message as [error].
     */
    class OracleAnswer(
        val canonical: ByteArray?,
        val error: String?,
        val panicked: Boolean = false,
    )

    /** How the two answers agree: the same bytes, both rejecting, or one of the three declared differences. */
    enum class Agreement {
        SAME_BYTES,
        BOTH_REJECT,
        DUPLICATE_KEY,
        NON_INTEGER,
        NON_INTEGER_OUT_OF_RANGE,
    }

    /** A difference outside the declared classes: a finding (spec §9.1 "Findings"). */
    class Difference(
        message: String,
    ) : AssertionError(message)

    /**
     * [input] through revokt and as [oracle] answered it; throws [Difference] for any undeclared difference. [parse] is
     * revokt's parser, uncapped; a test passes another to stand in for a broken one.
     */
    fun compare(
        input: ByteArray,
        oracle: OracleAnswer,
        parse: (ByteArray) -> JsonValue = { Json.parse(it, maxBytes = Long.MAX_VALUE) },
    ): Agreement {
        if (oracle.panicked) differ("canonical_json panicked: ${oracle.error}")
        val tree =
            try {
                parse(input)
            } catch (e: JsonParseException) {
                return when {
                    oracle.canonical == null -> {
                        Agreement.BOTH_REJECT
                    }

                    e.error != JsonError.DUPLICATE_KEY -> {
                        differ("canonical_json accepts, revokt rejects with ${e.error}")
                    }

                    !ReferenceDuplicateScan.hasDuplicate(input) -> {
                        differ("revokt rejects with DUPLICATE_KEY, but no object repeats a member name")
                    }

                    else -> {
                        Agreement.DUPLICATE_KEY
                    }
                }
            }
        val ours =
            try {
                CanonicalJson.write(tree)
            } catch (_: NonIntegerNumberException) {
                if (!hasDecimal(tree)) differ("revokt refuses a tree with no non-integer number")
                if (oracle.canonical != null) return Agreement.NON_INTEGER
                if ("number out of range" !in oracle.error.orEmpty()) {
                    differ("both refuse, canonical_json not for a number out of range: ${oracle.error}")
                }
                return Agreement.NON_INTEGER_OUT_OF_RANGE
            }
        val theirs = oracle.canonical ?: differ("canonical_json rejects, revokt accepts: ${oracle.error}")
        if (!ours.contentEquals(theirs)) differ("revokt and canonical_json write different canonical JSON")
        return Agreement.SAME_BYTES
    }

    /** A finding: [reason] names the difference, never the input's bytes. */
    private fun differ(reason: String): Nothing = throw Difference(reason)

    /** Whether [value] holds a [JsonDecimal], which revokt refuses to serialise (#227). */
    private fun hasDecimal(value: JsonValue): Boolean =
        when (value) {
            is JsonDecimal -> true
            is JsonArray -> (0 until value.size).any { hasDecimal(value[it]) }
            is JsonObject -> (0 until value.size).any { hasDecimal(value.valueAt(it)) }
            else -> false
        }
}
