// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.json

import dev.revokt.engine.json.CanonicalJsonDifferential.Agreement
import dev.revokt.engine.json.CanonicalJsonDifferential.Difference
import dev.revokt.engine.json.CanonicalJsonDifferential.OracleAnswer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * How strict [CanonicalJsonDifferential.compare] is (#100, r498), JDK-only, on made-up oracle answers: the recorded
 * goldens only reach the classes it admits, so these hold every branch that must fail, and each declared class. A
 * comparison that admitted more would leave the nightly differential silent.
 */
class CanonicalJsonDifferentialTest {
    private fun ok(canonical: String) = OracleAnswer(canonical.encodeToByteArray(), null)

    private fun err(message: String) = OracleAnswer(null, message)

    private fun compare(
        input: String,
        oracle: OracleAnswer,
    ) = CanonicalJsonDifferential.compare(input.encodeToByteArray(), oracle)

    @Test
    fun `each declared class and each agreement passes`() {
        assertEquals(Agreement.SAME_BYTES, compare("""{"b": 1, "a": [2]}""", ok("""{"a":[2],"b":1}""")))
        assertEquals(
            Agreement.SAME_BYTES,
            compare("""{"abcdefgh1":1,"abcdefgh2":2}""", ok("""{"abcdefgh1":1,"abcdefgh2":2}""")),
        )
        assertEquals(Agreement.BOTH_REJECT, compare("[1,]", err("expected value at line 1 column 4")))
        assertEquals(Agreement.DUPLICATE_KEY, compare("""{"a":1,"a":2}""", ok("""{"a":2}""")))
        assertEquals(Agreement.DUPLICATE_KEY, compare("""[{"x":{"a":1,"a":2}}]""", ok("""[{"x":{"a":2}}]""")))
        assertEquals(Agreement.NON_INTEGER, compare("[1.5]", ok("[1.5E0]")))
        assertEquals(
            Agreement.NON_INTEGER_OUT_OF_RANGE,
            compare("[1e400]", err("number out of range at line 1 column 6")),
        )
    }

    @Test
    fun `a canonical_json panic fails`() {
        assertFailsWith<Difference> { compare("[1]", OracleAnswer(null, "panicked at x", panicked = true)) }
    }

    @Test
    fun `a decimal both refuse, canonical_json not for a number out of range, fails`() {
        assertFailsWith<Difference> { compare("[1.5]", err("recursion limit exceeded at line 1 column 2")) }
    }

    @Test
    fun `revokt accepting what canonical_json rejects fails`() {
        assertFailsWith<Difference> { compare("[1]", err("expected value at line 1 column 1")) }
    }

    @Test
    fun `canonical_json accepting what revokt rejects outside the declared classes fails`() {
        assertFailsWith<Difference> { compare("[01]", ok("[1]")) }
    }

    @Test
    fun `different bytes when both accept fail`() {
        assertFailsWith<Difference> { compare("[1]", ok("[2]")) }
    }

    @Test
    fun `a rejection revokt labels DUPLICATE_KEY without a repeated member name fails`() {
        // A parser whose duplicate check compares only 8 characters of each name (r498's mutant) reports this input.
        val input = """{"abcdefgh1":1,"abcdefgh2":2}""".encodeToByteArray()
        assertFailsWith<Difference> {
            CanonicalJsonDifferential.compare(input, ok("""{"abcdefgh1":1,"abcdefgh2":2}""")) {
                throw JsonParseException(JsonError.DUPLICATE_KEY, 14)
            }
        }
        // Another rejection labelled DUPLICATE_KEY: an input with no object at all.
        assertFailsWith<Difference> {
            CanonicalJsonDifferential.compare("[1,1]".encodeToByteArray(), ok("[1,1]")) {
                throw JsonParseException(JsonError.DUPLICATE_KEY, 0)
            }
        }
    }

    @Test
    fun `the reference scan finds repeated member names after unescaping, and only those`() {
        fun dup(text: String) = ReferenceDuplicateScan.hasDuplicate(text.encodeToByteArray())
        assertTrue(dup("""{"a":1,"a":2}"""))
        assertTrue(dup(""" { "a" : 1 , "a" : 2 } """))
        assertTrue(dup("""[0, {"k": [{"😀": 1, "😀": 2}]}]"""))
        assertTrue(dup("""{"x":{"a":"\"","a":null}}"""))
        assertFalse(dup("""{"abcdefgh1":1,"abcdefgh2":2}"""))
        assertFalse(dup("""{"a":{"a":1},"b":{"a":2}}"""))
        assertFalse(dup("""[{"a":1},{"a":1}]"""))
        assertFalse(dup("""{"a\"":1,"a":2}"""))
        assertFalse(dup("""{}"""))
        // Malformed text is never a duplicate, so the comparison fails closed on it.
        assertFalse(dup("""{"a":1,"a":2"""))
        assertFalse(dup("""{"a":1,"a":2} x"""))
    }
}
