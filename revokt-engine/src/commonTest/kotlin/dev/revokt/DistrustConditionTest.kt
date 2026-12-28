// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** Spec §4.1 "Distrust conditions": the compiled form, equality and the effective table. */
@OptIn(RevoktInternalApi::class)
class DistrustConditionTest {
    private val issuers =
        """{"conditionFormat":1,"facts":1,""" +
            """"expression":"cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"",""" +
            """"distrusts":{"EC_P256":["ISSUER_SYSTEM"]}}"""

    private fun json(
        distrusts: String,
        format: String = "1",
        facts: String = "1",
        expression: String = "\"x\"",
    ): String = """{"conditionFormat":$format,"facts":$facts,"expression":$expression,"distrusts":$distrusts}"""

    private fun compiled(matches: (KeyAlgorithm, Boolean, Boolean) -> Boolean): DistrustCondition =
        DistrustCondition.compiled("x", matches)

    @Test
    fun `condition toJson and parse round trip`() {
        val condition = DistrustCondition.parse(issuers)
        assertEquals(issuers, condition.toJson())
        val built =
            DistrustCondition.compiled(
                "cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"",
            ) { key, issuer, system ->
                issuer && system && key == KeyAlgorithm.EC_P256
            }
        assertEquals(issuers, built.toJson())
        assertEquals(condition, built)
        assertTrue("cert.isIssuer" in condition.toString(), condition.toString())
    }

    @Test
    fun `condition toJson writes one ASCII line in a fixed order`() {
        val shuffled =
            """ { "distrusts" : { "UNKNOWN" : [ "LEAF_ADDED" ],
                "RSA":["ISSUER_ADDED","ISSUER_SYSTEM","LEAF_ADDED","LEAF_SYSTEM"] },
                "expression":"a\n\u00e9\ud83d\ude00\"", "facts":1, "conditionFormat":1 } """
        assertEquals(
            """{"conditionFormat":1,"facts":1,"expression":"a\n\u00e9\ud83d\ude00\"","distrusts":""" +
                """{"RSA":["LEAF_SYSTEM","LEAF_ADDED","ISSUER_SYSTEM","ISSUER_ADDED"],"UNKNOWN":["LEAF_ADDED"]}}""",
            DistrustCondition.parse(shuffled).toJson(),
        )
    }

    @Test
    fun `condition parse refuses what is not a compiled condition`() {
        val one = """{"RSA":["LEAF_ADDED"]}"""
        DistrustCondition.parse(json(one))
        val bad =
            mapOf(
                "nothing" to "",
                "not JSON" to "cert.isIssuer",
                "not an object" to "[]",
                "trailing text" to json(one) + "x",
                "a missing member" to """{"conditionFormat":1,"facts":1,"distrusts":$one}""",
                "an unknown member" to json(one).dropLast(1) + ""","more":1}""",
                "a repeated member" to json(one).dropLast(1) + ""","facts":1}""",
                "another format" to json(one, format = "2"),
                "a format that is not an integer" to json(one, format = "1.0"),
                "a format that is a string" to json(one, format = "\"1\""),
                "a newer facts version" to json(one, facts = "2"),
                "facts version 0" to json(one, facts = "0"),
                "an expression that is not a string" to json(one, expression = "null"),
                "an expression with a lone surrogate" to json(one, expression = "\"\\ud800\""),
                "text with a lone surrogate" to json(one, expression = "\"\ud800\""),
                "distrusts that is not an object" to json("[]"),
                "an unknown algorithm" to json("""{"EC_P265":["LEAF_ADDED"]}"""),
                "a repeated algorithm" to json("""{"RSA":["LEAF_ADDED"],"RSA":["LEAF_SYSTEM"]}"""),
                "positions that are not an array" to json("""{"RSA":"LEAF_ADDED"}"""),
                "no position" to json("""{"RSA":[]}"""),
                "an unknown position" to json("""{"RSA":["ROOT"]}"""),
                "a position that is not a string" to json("""{"RSA":[1]}"""),
                "a repeated position" to json("""{"RSA":["LEAF_ADDED","LEAF_ADDED"]}"""),
            )
        for ((what, text) in bad) assertFailsWith<IllegalArgumentException>(what) { DistrustCondition.parse(text) }
    }

    @Test
    fun `condition parse reads 16 KiB of UTF-8 and no more`() {
        val empty = json("""{"RSA":["LEAF_ADDED"]}""", expression = "\"\"").length
        val fits = json("""{"RSA":["LEAF_ADDED"]}""", expression = "\"${"a".repeat(16_384 - empty)}\"")
        assertEquals(16_384, fits.length)
        DistrustCondition.parse(fits)
        assertFailsWith<IllegalArgumentException> { DistrustCondition.parse("$fits ") }
        // Whatever toJson() writes, parse reads: 2-byte characters that fit as UTF-8, and not as escapes.
        assertFailsWith<IllegalArgumentException> {
            DistrustCondition.parse(json("""{"RSA":["LEAF_ADDED"]}""", expression = "\"${"\u00e9".repeat(4_000)}\""))
        }
        // As many characters, but one is two bytes.
        assertFailsWith<IllegalArgumentException> { DistrustCondition.parse(fits.replaceFirst("a", "\u00e9")) }
    }

    @Test
    fun `condition whose effective table is empty or full is refused`() {
        assertFailsWith<IllegalArgumentException>("empty") { DistrustCondition.parse(json("{}")) }
        assertFailsWith<IllegalArgumentException>("empty") { compiled { _, _, _ -> false } }
        assertFailsWith<IllegalArgumentException>("full") { compiled { _, _, _ -> true } }
        // True for 40 of the 44 inputs, and for EC_UNNAMED through the other EC names.
        assertFailsWith<IllegalArgumentException>("full") { compiled { key, _, _ -> key != KeyAlgorithm.EC_UNNAMED } }
        // Full only where the root's origin is unknown: not refused.
        compiled { _, _, system -> system }
        // One input short of full.
        compiled { key, issuer, system -> !(key == KeyAlgorithm.UNKNOWN && issuer && system) }
    }

    @Test
    fun `condition whose JSON would not fit is refused when it is compiled`() {
        val control = "//" + "\u0001".repeat(4_000)
        assertFailsWith<IllegalArgumentException> {
            DistrustCondition.compiled(control) { key, _, _ -> key == KeyAlgorithm.RSA }
        }
    }

    @Test
    fun `condition equality is by table and not by expression`() {
        val table = """{"RSA":["LEAF_ADDED"]}"""
        val a = DistrustCondition.parse(json(table, expression = "\"a\""))
        val b = DistrustCondition.parse(json(table, expression = "\"b\""))
        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
        assertNotEquals(a, DistrustCondition.parse(json("""{"RSA":["LEAF_SYSTEM"]}""")))
        assertNotEquals(a, DistrustCondition.parse(json("""{"ED448":["LEAF_ADDED"]}""")))
        assertFalse(a.equals(table))
    }

    @Test
    fun `condition certain facts give the table as written`() {
        val condition = compiled { key, issuer, system -> key == KeyAlgorithm.RSA && issuer && !system }
        for (key in KeyAlgorithm.entries) {
            for (issuer in listOf(true, false)) {
                for (system in listOf(true, false)) {
                    assertEquals(
                        key == KeyAlgorithm.RSA && issuer && !system,
                        condition.distrusts(key, issuer, system),
                        "$key $issuer $system",
                    )
                }
            }
        }
    }

    @Test
    fun `condition EC_UNNAMED is distrusted by a curve and by its negation`() {
        val p256 = compiled { key, _, _ -> key == KeyAlgorithm.EC_P256 }
        val notP256 = compiled { key, _, _ -> key != KeyAlgorithm.EC_P256 }
        val rsa = compiled { key, _, _ -> key == KeyAlgorithm.RSA }
        val unnamed = compiled { key, _, _ -> key == KeyAlgorithm.EC_UNNAMED }
        for (issuer in listOf(true, false)) {
            for (system in listOf(true, false, null)) {
                assertTrue(p256.distrusts(KeyAlgorithm.EC_UNNAMED, issuer, system))
                assertTrue(notP256.distrusts(KeyAlgorithm.EC_UNNAMED, issuer, system))
                assertTrue(unnamed.distrusts(KeyAlgorithm.EC_UNNAMED, issuer, system))
                assertFalse(rsa.distrusts(KeyAlgorithm.EC_UNNAMED, issuer, system))
                // Only EC_UNNAMED is uncertain.
                assertFalse(p256.distrusts(KeyAlgorithm.EC_OTHER, issuer, system))
                assertFalse(notP256.distrusts(KeyAlgorithm.EC_P256, issuer, system))
            }
        }
    }

    @Test
    fun `condition an unknown origin is distrusted by either value`() {
        val system = compiled { key, _, system -> system && key == KeyAlgorithm.RSA }
        val added = compiled { key, _, system -> !system && key == KeyAlgorithm.RSA }
        assertTrue(system.distrusts(KeyAlgorithm.RSA, isIssuer = true, isSystem = null))
        assertTrue(added.distrusts(KeyAlgorithm.RSA, isIssuer = true, isSystem = null))
        assertFalse(system.distrusts(KeyAlgorithm.ED448, isIssuer = true, isSystem = null))
        // Both facts uncertain: one consistent pair is enough.
        val both = compiled { key, issuer, system -> !issuer && system && key == KeyAlgorithm.EC_P521 }
        assertTrue(both.distrusts(KeyAlgorithm.EC_UNNAMED, isIssuer = false, isSystem = null))
        assertFalse(both.distrusts(KeyAlgorithm.EC_UNNAMED, isIssuer = false, isSystem = false))
        assertFalse(both.distrusts(KeyAlgorithm.EC_UNNAMED, isIssuer = true, isSystem = null))
    }

    @Test
    fun `condition the whole expression is evaluated for each value`() {
        // cert.key == "EC_P256" && cert.key != "EC_P256": false for every value, though each comparison can be true.
        val rsaOrNever =
            compiled { key, _, _ ->
                key == KeyAlgorithm.RSA || (key == KeyAlgorithm.EC_P256 && key != KeyAlgorithm.EC_P256)
            }
        assertFalse(rsaOrNever.distrusts(KeyAlgorithm.EC_UNNAMED, isIssuer = true, isSystem = null))
    }
}
