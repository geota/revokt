// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.policy.Answer
import okio.ByteString
import okio.ByteString.Companion.decodeHex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** Spec §4.1 "The compiled form" and "Unknown values": what a table says, which are refused, and when two are equal. */
@OptIn(RevoktInternalApi::class)
class DistrustConditionTest {
    private val issuers =
        """{"conditionFormat":1,"facts":1,""" +
            """"expression":"cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"",""" +
            """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},""" +
            """"distrusts":"10"}"""

    private fun json(
        axes: String,
        distrusts: String = "\"8\"",
        format: String = "1",
        facts: String = "1",
        expression: String = "\"x\"",
    ): String =
        """{"conditionFormat":$format,"facts":$facts,"expression":$expression,"axes":$axes,"distrusts":$distrusts}"""

    private fun compiled(matches: (KeyAlgorithm, Boolean, Boolean) -> Boolean): DistrustCondition =
        DistrustCondition.compiled("x") { key, _, issuer, system -> matches(key, issuer, system) }

    private fun hashed(
        vararg hashes: String,
        matches: (KeyAlgorithm, String?, Boolean, Boolean) -> Boolean,
    ): DistrustCondition = DistrustCondition.compiled("x", hashes.toSet(), matches)

    private fun DistrustCondition.asks(
        key: KeyAlgorithm?,
        isIssuer: Boolean,
        isSystem: Boolean?,
        hash: ByteString? = OTHER,
    ): Answer = distrusts(key, hash, isIssuer, isSystem)

    @Test
    fun `condition toJson and parse round trip`() {
        val condition = DistrustCondition.parse(issuers)
        assertEquals(issuers, condition.toJson())
        val built =
            DistrustCondition.compiled(
                "cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"",
            ) { key, _, issuer, system ->
                issuer && system && key == KeyAlgorithm.EC_P256
            }
        assertEquals(issuers, built.toJson())
        assertEquals(condition, built)
        assertTrue("cert.isIssuer" in condition.toString(), condition.toString())
    }

    @Test
    fun `condition toJson writes one ASCII line in a fixed order`() {
        val shuffled =
            """ { "distrusts" : "b", "axes" : { "root.isSystem" : [ false, true ],
                "cert.key":[["RSA", "ED448"]] },
                "expression":"a\n\u00e9\ud83d\ude00\"", "facts":1, "conditionFormat":1 } """
        assertEquals(
            """{"conditionFormat":1,"facts":1,"expression":"a\n\u00e9\ud83d\ude00\"",""" +
                """"axes":{"cert.key":[["RSA","ED448"]],"root.isSystem":[false,true]},"distrusts":"b"}""",
            DistrustCondition.parse(shuffled).toJson(),
        )
    }

    @Test
    fun `condition parse refuses what is not a compiled condition`() {
        val one = """{"cert.key":[["RSA"]]}"""
        DistrustCondition.parse(json(one))
        val bad =
            mapOf(
                "nothing" to "",
                "not JSON" to "cert.isIssuer",
                "not an object" to "[]",
                "trailing text" to json(one) + "x",
                "a missing member" to """{"conditionFormat":1,"facts":1,"axes":$one,"distrusts":"8"}""",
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
                "the first layout" to
                    """{"conditionFormat":1,"facts":1,"expression":"x","distrusts":{"RSA":["LEAF_ADDED"]}}""",
            )
        for ((what, text) in bad) assertFailsWith<IllegalArgumentException>(what) { DistrustCondition.parse(text) }
    }

    @Test
    fun `condition parse refuses axes the compiler does not write`() {
        val flag = """"cert.isIssuer":[false,true]"""
        val bad =
            mapOf(
                "axes that are not an object" to json("[]"),
                "an unknown fact" to json("""{"cert.kee":[["RSA"]]}"""),
                "a fact of a later version" to json("""{"root.spkiSha256":[["$A"]]}"""),
                "a repeated fact" to json("""{"cert.key":[["RSA"]],"cert.key":[["RSA"]]}"""),
                "a fact that is not an array" to json("""{"cert.key":"RSA"}"""),
                "a group that is not an array" to json("""{"cert.key":["RSA"]}"""),
                "an empty group" to json("""{"cert.key":[["RSA"],[]]}"""),
                "no group" to json("""{"cert.key":[]}"""),
                "an unknown algorithm" to json("""{"cert.key":[["EC_P265"]]}"""),
                "the algorithm that stands for the rest" to json("""{"cert.key":[["UNKNOWN"]]}"""),
                "a name that is not a string" to json("""{"cert.key":[[1]]}"""),
                "a name twice in one group" to json("""{"cert.key":[["RSA","RSA"]]}"""),
                "a name in two groups" to json("""{"cert.key":[["RSA"],["RSA"]],$flag}""", "\"60\""),
                "a short hash" to json("""{"cert.spkiSha256":[["${A.drop(1)}"]]}"""),
                "a long hash" to json("""{"cert.spkiSha256":[["${A}0"]]}"""),
                "a hash in upper case" to json("""{"cert.spkiSha256":[["${A.uppercase()}"]]}"""),
                "a hash with another letter" to json("""{"cert.spkiSha256":[["${"g".repeat(64)}"]]}"""),
                "a hash twice" to json("""{"cert.spkiSha256":[["$A","$A"]]}"""),
                "a bool with one value" to json("""{"cert.isIssuer":[true]}"""),
                "a bool the other way round" to json("""{"cert.isIssuer":[true,false]}"""),
                "a bool as text" to json("""{"cert.isIssuer":["false","true"]}"""),
                "a bool with groups" to json("""{"cert.isIssuer":[[false],[true]]}"""),
            )
        for ((what, text) in bad) assertFailsWith<IllegalArgumentException>(what) { DistrustCondition.parse(text) }
    }

    @Test
    fun `condition parse refuses answers that do not fit the axes, or are not in the smallest table`() {
        val key = """"cert.key":[["RSA"]]"""
        val issuer = """"cert.isIssuer":[false,true]"""
        DistrustCondition.parse(json("{$key,$issuer}", "\"4\""))
        val bad =
            mapOf(
                "answers that are not a string" to json("{$key}", "8"),
                "no digit" to json("{$key}", "\"\""),
                "a digit too many" to json("{$key}", "\"80\""),
                "a digit too few" to json("{$key,$issuer,\"root.isSystem\":[false,true]}", "\"8\""),
                "a digit in upper case" to json("{$key,$issuer}", "\"B\""),
                "a character that is no digit" to json("{$key,$issuer}", "\"g\""),
                "a sign" to json("{$key,$issuer}", "\"-\""),
                "an unused bit that is set" to json("{$key}", "\"9\""),
                "a fact that changes nothing" to json("{$key,$issuer}", "\"c\""),
                "two groups with the same answers" to json("""{"cert.key":[["RSA"],["ED448"]]}""", "\"c\""),
                "a group that answers as the rest" to json("""{"cert.key":[["RSA"],["ED448"]]}""", "\"8\""),
                "names out of order" to json("""{"cert.key":[["ED448","RSA"]]}"""),
                "groups out of order" to json("""{"cert.key":[["ED448"],["RSA"]],$issuer}""", "\"60\""),
                "hashes out of order" to json("""{"cert.spkiSha256":[["$B","$A"]]}"""),
            )
        for ((what, text) in bad) assertFailsWith<IllegalArgumentException>(what) { DistrustCondition.parse(text) }
        DistrustCondition.parse(json("""{"cert.key":[["RSA"],["ED448"]],$issuer}""", "\"60\""))
        DistrustCondition.parse(json("""{"cert.spkiSha256":[["$A","$B"]]}"""))
    }

    @Test
    fun `condition over more than 16384 combinations is refused before it is evaluated`() {
        val hashes = Array(16_384 / 44) { it.toString(16).padStart(64, '0') }
        val e =
            assertFailsWith<IllegalArgumentException> {
                hashed(*hashes) { _, _, _, _ -> error("evaluated") }
            }
        assertTrue("cert.spkiSha256 has 373, cert.key has 11" in e.message.orEmpty(), e.message)
        // One fewer fits: the 371 hashes are one group, though they do not fit 16 KiB of JSON.
        val long =
            assertFailsWith<IllegalArgumentException> {
                hashed(*hashes.drop(1).toTypedArray()) { _, h, _, _ ->
                    h !=
                        null
                }
            }
        assertTrue("16 KiB" in long.message.orEmpty(), long.message)
    }

    @Test
    fun `condition parse reads 16 KiB of UTF-8 and no more`() {
        val one = """{"cert.key":[["RSA"]]}"""
        val empty = json(one, expression = "\"\"").length
        val fits = json(one, expression = "\"${"a".repeat(16_384 - empty)}\"")
        assertEquals(16_384, fits.length)
        DistrustCondition.parse(fits)
        assertFailsWith<IllegalArgumentException> { DistrustCondition.parse("$fits ") }
        // Whatever toJson() writes, parse reads: 2-byte characters that fit as UTF-8, and not as escapes.
        assertFailsWith<IllegalArgumentException> {
            DistrustCondition.parse(json(one, expression = "\"${"\u00e9".repeat(4_000)}\""))
        }
        // Bytes are counted, of the text as given: the last fits as characters, and would without its spaces.
        val spaced = json(one, expression = "\"\u00e9\"")
        DistrustCondition.parse(spaced.padEnd(16_383))
        assertFailsWith<IllegalArgumentException> { DistrustCondition.parse(spaced.padEnd(16_384)) }
    }

    @Test
    fun `condition that distrusts nothing or everything is refused`() {
        assertFailsWith<IllegalArgumentException>("empty") { DistrustCondition.parse(json("{}", "\"0\"")) }
        assertFailsWith<IllegalArgumentException>("full") { DistrustCondition.parse(json("{}", "\"8\"")) }
        assertFailsWith<IllegalArgumentException>("empty") { compiled { _, _, _ -> false } }
        assertFailsWith<IllegalArgumentException>("full") { compiled { _, _, _ -> true } }
        // False for EC_UNNAMED alone, which can be any other curve.
        assertFailsWith<IllegalArgumentException>("full") { compiled { key, _, _ -> key != KeyAlgorithm.EC_UNNAMED } }
        assertFailsWith<IllegalArgumentException>("full") {
            compiled { key, issuer, _ -> key != KeyAlgorithm.EC_UNNAMED || issuer }
        }
        // Full only where the root's origin is unknown: not refused.
        compiled { _, _, system -> system }
        // One input short of full.
        compiled { key, issuer, system -> !(key == KeyAlgorithm.UNKNOWN && issuer && system) }
        hashed(A) { _, hash, _, _ -> hash == null }
        assertFailsWith<IllegalArgumentException>("full") {
            hashed(A) { key, hash, _, _ -> key != KeyAlgorithm.EC_UNNAMED || hash != A }
        }
    }

    @Test
    fun `condition whose JSON would not fit is refused when it is compiled`() {
        val control = "//" + "\u0001".repeat(4_000)
        assertFailsWith<IllegalArgumentException> {
            DistrustCondition.compiled(control) { key, _, _, _ -> key == KeyAlgorithm.RSA }
        }
    }

    @Test
    fun `condition equality is by table and not by expression`() {
        val table = """{"cert.key":[["RSA"]]}"""
        val a = DistrustCondition.parse(json(table, expression = "\"a\""))
        val b = DistrustCondition.parse(json(table, expression = "\"b\""))
        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
        assertNotEquals(a, DistrustCondition.parse(json(table, "\"4\"")))
        assertNotEquals(a, DistrustCondition.parse(json("""{"cert.key":[["ED448"]]}""")))
        assertNotEquals(a, DistrustCondition.parse(json("""{"cert.spkiSha256":[["$A"]]}""")))
        assertFalse(a.equals(table))
    }

    @Test
    fun `condition known facts give the table as written`() {
        val condition =
            hashed(A, B) { key, hash, issuer, system ->
                if (hash == B) !issuer else (key == KeyAlgorithm.RSA && issuer && !system) || (hash == A && system)
            }
        for (key in KeyAlgorithm.entries - KeyAlgorithm.EC_UNNAMED) {
            for ((issuer, system) in FLAGS) {
                val rsa = key == KeyAlgorithm.RSA && issuer && !system
                val at = "$key $issuer $system"
                assertEquals(all(rsa), condition.asks(key, issuer, system), at)
                assertEquals(all(rsa || system), condition.asks(key, issuer, system, A.decodeHex()), at)
                assertEquals(all(!issuer), condition.asks(key, issuer, system, B.decodeHex()), at)
            }
        }
    }

    private fun all(distrusted: Boolean) = if (distrusted) Answer.ALL else Answer.NONE

    @Test
    fun `condition EC_UNNAMED is distrusted by a curve and by its negation`() {
        val unnamed = KeyAlgorithm.EC_UNNAMED
        val p256 = compiled { key, _, _ -> key == KeyAlgorithm.EC_P256 }
        val notP256 = compiled { key, _, _ -> key != KeyAlgorithm.EC_P256 }
        val rsa = compiled { key, _, _ -> key == KeyAlgorithm.RSA }
        val curves = compiled { key, _, _ -> key.name.startsWith("EC_") }
        for (issuer in listOf(true, false)) {
            for (system in listOf(true, false, null)) {
                assertEquals(Answer.SOME, p256.asks(unnamed, issuer, system))
                assertEquals(Answer.SOME, notP256.asks(unnamed, issuer, system))
                assertEquals(Answer.SOME, compiled { key, _, _ -> key == unnamed }.asks(unnamed, issuer, system))
                assertEquals(Answer.NONE, rsa.asks(unnamed, issuer, system))
                assertEquals(Answer.ALL, curves.asks(unnamed, issuer, system), "whatever the curve")
                // Only EC_UNNAMED is uncertain.
                assertEquals(Answer.NONE, p256.asks(KeyAlgorithm.EC_OTHER, issuer, system))
                assertEquals(Answer.NONE, notP256.asks(KeyAlgorithm.EC_P256, issuer, system))
            }
        }
    }

    @Test
    fun `condition an unknown value is every value`() {
        val system = compiled { key, _, system -> system && key == KeyAlgorithm.RSA }
        assertEquals(Answer.SOME, system.asks(KeyAlgorithm.RSA, isIssuer = true, isSystem = null))
        assertEquals(Answer.NONE, system.asks(KeyAlgorithm.ED448, isIssuer = true, isSystem = null))
        assertEquals(Answer.SOME, system.asks(null, isIssuer = true, isSystem = true))
        assertEquals(Answer.NONE, system.asks(null, isIssuer = true, isSystem = false))
        // Two unknown facts: one consistent pair is enough.
        val both = compiled { key, issuer, shipped -> !issuer && shipped && key == KeyAlgorithm.EC_P521 }
        assertEquals(Answer.SOME, both.asks(KeyAlgorithm.EC_UNNAMED, isIssuer = false, isSystem = null))
        assertEquals(Answer.NONE, both.asks(KeyAlgorithm.EC_UNNAMED, isIssuer = false, isSystem = false))
        assertEquals(Answer.NONE, both.asks(KeyAlgorithm.EC_UNNAMED, isIssuer = true, isSystem = null))
        // An unknown key: its hash too can be any.
        val blocked = hashed(A) { _, hash, issuer, _ -> issuer && hash == A }
        assertEquals(Answer.SOME, blocked.asks(null, isIssuer = true, isSystem = null, hash = null))
        assertEquals(Answer.ALL, blocked.asks(null, isIssuer = true, isSystem = null, hash = A.decodeHex()))
        assertEquals(Answer.NONE, blocked.asks(null, isIssuer = true, isSystem = null))
        assertEquals(Answer.NONE, blocked.asks(null, isIssuer = false, isSystem = null, hash = null))
        assertTrue(blocked.distrustsAny(isIssuer = true, isSystem = false))
        assertFalse(blocked.distrustsAny(isIssuer = false, isSystem = null))
    }

    @Test
    fun `condition the whole expression is evaluated for each value`() {
        // cert.key == "EC_P256" && cert.key != "EC_P256": false for every value, though each comparison can be true.
        val rsaOrNever =
            compiled { key, _, _ ->
                key == KeyAlgorithm.RSA || (key == KeyAlgorithm.EC_P256 && key != KeyAlgorithm.EC_P256)
            }
        assertEquals(Answer.NONE, rsaOrNever.asks(KeyAlgorithm.EC_UNNAMED, isIssuer = true, isSystem = null))
    }

    private companion object {
        val A = "0a".repeat(32)
        val B = "b1".repeat(32)
        val OTHER = "ff".repeat(32).decodeHex()
        val FLAGS = listOf(false, true).flatMap { a -> listOf(false, true).map { a to it } }
    }
}
