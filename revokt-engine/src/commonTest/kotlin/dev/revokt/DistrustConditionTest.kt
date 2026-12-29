// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.policy.Answer
import dev.revokt.engine.policy.KeyFacts
import dev.revokt.engine.policy.LeafFacts
import dev.revokt.engine.policy.RootFacts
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
        compiledCondition { key, _, issuer, system -> matches(key, issuer, system) }

    private fun hashed(
        vararg hashes: String,
        matches: (KeyAlgorithm, String?, Boolean, Boolean) -> Boolean,
    ): DistrustCondition = compiledCondition(hashes.toSet(), matches = matches)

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
            compiledCondition(expression = "cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"") {
                key,
                _,
                issuer,
                system,
                ->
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
                "a fact of a later version" to json("""{"host.ip":[["192.0.2.1"]]}"""),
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
    fun `condition counts a bool only when the expression uses it`() {
        // 128 ranges each: 16,384 combinations.
        val bounds = (1L..126L).toSet()

        fun compiled(vararg bools: String) =
            DistrustCondition.compiled(
                "x",
                bools.associateWith { emptySet<Any>() } +
                    mapOf("leaf.notBefore" to bounds, "leaf.lifetimeSeconds" to bounds),
            ) {
                assertEquals(listOf<Any?>(false, false), listOf(it["cert.isIssuer"], it["root.isSystem"]))
                it["leaf.notBefore"] == 5L
            }
        assertTrue(""""axes":{"leaf.notBefore":[5,6]}""" in compiled().toJson())
        for (bool in listOf("cert.isIssuer", "root.isSystem")) {
            val e = assertFailsWith<IllegalArgumentException> { compiled(bool) }
            assertTrue("32768 combinations, over 16384" in e.message.orEmpty(), e.message)
        }
    }

    @Test
    fun `condition parse takes 16384 combinations and refuses more before it reads the answers`() {
        val starts = (1..127).joinToString(",", "[", "]")
        // Neighbours differ along both axes, as in a smallest table.
        val board = List(64) { "5".repeat(32) + "a".repeat(32) }.joinToString("")
        val most = json("""{"leaf.notBefore":$starts,"leaf.lifetimeSeconds":$starts}""", "\"$board\"")
        assertEquals(most, DistrustCondition.parse(most).toJson())
        val over = json("""{"leaf.notBefore":[${starts.trim('[', ']')},128],"leaf.lifetimeSeconds":$starts}""", "0")
        val e = assertFailsWith<IllegalArgumentException> { DistrustCondition.parse(over) }
        assertTrue("16512 combinations, over 16384" in e.message.orEmpty(), e.message)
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
            compiledCondition(expression = control) { key, _, _, _ -> key == KeyAlgorithm.RSA }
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
    }

    /** `cert.key` RSA, a length, the leaf's times and the root's key [A], each with one bound. */
    private fun values(matches: (Map<String, Any>) -> Boolean): DistrustCondition =
        DistrustCondition.compiled(
            "x",
            BOOLS +
                mapOf(
                    "cert.key" to setOf("RSA"),
                    "cert.rsaBits" to setOf(2_048L),
                    "leaf.notBefore" to setOf(1_000L),
                    "leaf.lifetimeSeconds" to setOf(60L),
                    "root.spkiSha256" to setOf(A),
                ),
            matches,
        )

    private fun DistrustCondition.answer(
        key: KeyAlgorithm? = KeyAlgorithm.ED448,
        rsaBits: Int? = null,
        notBefore: Long? = null,
        lifetime: Long? = null,
        root: String? = null,
    ): Answer {
        val leaf = LeafFacts(notBefore?.times(1_000), lifetime?.let { (notBefore ?: 0) + it }?.times(1_000))
        return distrusts(
            KeyFacts(key, null) { rsaBits },
            isIssuer = false,
            leaf,
            RootFacts(null, root?.decodeHex()),
            null,
        )
    }

    @Test
    fun `condition a number is in the range between two bounds, and unknown it is every number`() {
        val short = values { it["cert.key"] == "RSA" && (it.getValue("cert.rsaBits") as Long) < 2_048 }
        assertTrue(""""axes":{"cert.key":[["RSA"]],"cert.rsaBits":[2048]},"distrusts":"8"}""" in short.toJson())
        for ((bits, answer) in listOf(
            1 to Answer.ALL,
            2_047 to Answer.ALL,
            2_048 to Answer.NONE,
            2_049 to Answer.NONE,
        )) {
            assertEquals(answer, short.answer(KeyAlgorithm.RSA, bits), "$bits")
        }
        assertEquals(Answer.SOME, short.answer(KeyAlgorithm.RSA))
        assertEquals(Answer.SOME, short.answer(key = null))
        assertEquals(Answer.SOME, short.answer(key = null, rsaBits = 4_096), "a length of no known key")
        assertEquals(Answer.NONE, short.answer(KeyAlgorithm.UNKNOWN), "a key that is not RSA has no length")

        val exact = values { it["leaf.notBefore"] == 1_000L }
        assertTrue(""""axes":{"leaf.notBefore":[1000,1001]},"distrusts":"4"}""" in exact.toJson(), exact.toJson())
        for ((time, answer) in listOf(
            0L to Answer.NONE,
            999L to Answer.NONE,
            1_000L to Answer.ALL,
            1_001L to Answer.NONE,
        )) {
            assertEquals(answer, exact.answer(notBefore = time), "$time")
        }
        assertEquals(Answer.SOME, exact.answer())

        val long = values { it.getValue("leaf.lifetimeSeconds") as Long > 60 }
        assertTrue(""""axes":{"leaf.lifetimeSeconds":[61]},"distrusts":"4"}""" in long.toJson(), long.toJson())
        for ((seconds, answer) in listOf(
            0L to Answer.NONE,
            60L to Answer.NONE,
            61L to Answer.ALL,
            -1L to Answer.SOME,
        )) {
            assertEquals(answer, long.answer(notBefore = 5_000, lifetime = seconds), "$seconds")
        }
        assertEquals(Answer.SOME, long.answer(notBefore = 5_000), "no end")
        assertEquals(Answer.SOME, long.answer(lifetime = 10), "no start")
    }

    @Test
    fun `condition a leaf time that is not a whole second from 1970 on is unknown`() {
        val exact = values { it["leaf.notBefore"] == 1_000L }
        for ((millis, answer) in listOf(1_000_000L to Answer.ALL, 1_000_001L to Answer.SOME, -1_000L to Answer.SOME)) {
            val leaf = LeafFacts(millis, null)
            assertEquals(
                answer,
                exact.distrusts(KeyFacts.UNKNOWN, isIssuer = false, leaf, RootFacts.UNKNOWN, null),
                "$millis",
            )
        }
    }

    @Test
    fun `condition a leaf is distrusted under every root only when no origin and no key of a root spares it`() {
        fun always(matches: (Map<String, Any>) -> Boolean) =
            values(
                matches,
            ).distrustsUnderEveryRoot(KeyFacts(KeyAlgorithm.RSA, null) { null }, LeafFacts(1_000_000, null), null)
        assertTrue(always { it["cert.key"] == "RSA" })
        assertTrue(always { it["leaf.notBefore"] == 1_000L })
        assertFalse(always { it["leaf.notBefore"] == 0L })
        assertFalse(always { it["root.spkiSha256"] == A })
        assertFalse(always { it["root.spkiSha256"] != A })
        assertFalse(always { it["root.isSystem"] == true })
        assertFalse(always { it["cert.key"] == "RSA" && (it["root.isSystem"] == true || it["root.spkiSha256"] != A) })
        assertFalse(always { it["cert.key"] == "RSA" && it["cert.isIssuer"] == true })
        // Under each root some length is distrusted, though not the same one.
        assertTrue(
            always {
                it["cert.key"] == "RSA" &&
                    ((it.getValue("cert.rsaBits") as Long) < 2_048) == (it["root.spkiSha256"] == A)
            },
        )
    }

    @Test
    fun `condition a root's key is one of those named or another, and unknown it is every key`() {
        val rooted = values { it["root.spkiSha256"] == A }
        assertEquals(Answer.ALL, rooted.answer(root = A))
        assertEquals(Answer.NONE, rooted.answer(root = B))
        assertEquals(Answer.SOME, rooted.answer())
        assertEquals(Answer.SOME, values { it["root.spkiSha256"] != A }.answer())
        // One root has one key in the whole condition, so the first branch is never met.
        val contradiction =
            values {
                val root = it["root.spkiSha256"]
                (root == A && root != A) || (it["cert.key"] == "RSA" && root == A)
            }
        assertEquals(Answer.NONE, contradiction.answer(KeyAlgorithm.ED448))
        assertEquals(Answer.SOME, contradiction.answer(KeyAlgorithm.RSA))
        // Neither key, or both: two groups, each tried alone.
        val hashes = mapOf("cert.key" to setOf("RSA"), "root.spkiSha256" to setOf(A, B))
        val two =
            DistrustCondition.compiled("x", hashes) {
                val root = it["root.spkiSha256"]
                if (it["cert.key"] == "RSA") root == A || root == B else root == A && root == B
            }
        assertEquals(Answer.NONE, two.answer(KeyAlgorithm.ED448))
        assertEquals(Answer.SOME, two.answer(KeyAlgorithm.RSA))
    }

    @Test
    fun `condition whose answer for a key that is not RSA needs its RSA length is refused`() {
        val guard = "cert.key == \"RSA\" &&"
        for (unguarded in listOf<(Map<String, Any>) -> Boolean>(
            { (it.getValue("cert.rsaBits") as Long) < 2_048 },
            { it["cert.key"] != "EC_P256" && (it.getValue("cert.rsaBits") as Long) < 2_048 },
            {
                it["cert.key"] == "ED448" && (
                    it.getValue(
                        "cert.rsaBits",
                    ) as Long
                ) < 2_048 && it["cert.isIssuer"] == true
            },
        )) {
            val e = assertFailsWith<IllegalArgumentException> { values(unguarded) }
            assertTrue(guard in e.message.orEmpty(), e.message)
        }
        values { it["cert.key"] != "RSA" || (it.getValue("cert.rsaBits") as Long) < 2_048 }
        // The same in a text: RSA has to be a group of its own.
        val bits = """"cert.rsaBits":[2048]"""
        DistrustCondition.parse(json("""{"cert.key":[["RSA"]],$bits}""", "\"8\""))
        for ((axes, distrusts) in listOf(
            "{$bits}" to "\"8\"",
            """{"cert.key":[["ED448"]],$bits}""" to "\"8\"",
            """{"cert.key":[["RSA","ED448"]],$bits}""" to "\"8\"",
            """{"cert.key":[["RSA"]],$bits}""" to "\"2\"",
        )) {
            val e = assertFailsWith<IllegalArgumentException>(axes) { DistrustCondition.parse(json(axes, distrusts)) }
            assertTrue(guard in e.message.orEmpty(), e.message)
        }
    }

    @Test
    fun `condition parse refuses ranges the compiler does not write`() {
        val day = 86_400L
        DistrustCondition.parse(json("""{"leaf.lifetimeSeconds":[$day,${2 * day}]}""", "\"a\""))
        DistrustCondition.parse(json("""{"leaf.notBefore":[253402300799]}"""))
        DistrustCondition.parse(json("""{"leaf.lifetimeSeconds":[${Long.MAX_VALUE}]}"""))
        val bad =
            mapOf(
                "no range" to """{"leaf.notBefore":[]}""",
                "0" to """{"leaf.notBefore":[0]}""",
                "a negative number" to """{"leaf.lifetimeSeconds":[-1]}""",
                "a time after 9999" to """{"leaf.notBefore":[253402300800]}""",
                "a number over a Long" to """{"leaf.lifetimeSeconds":[9223372036854775808]}""",
                "a number that is not whole" to """{"leaf.lifetimeSeconds":[1.5]}""",
                "a number as text" to """{"leaf.lifetimeSeconds":["1"]}""",
                "a range in a group" to """{"leaf.lifetimeSeconds":[[1]]}""",
                "ranges as text" to """{"leaf.lifetimeSeconds":"1"}""",
                "a bool" to """{"leaf.lifetimeSeconds":[false,true]}""",
                "a short hash" to """{"root.spkiSha256":[["${A.drop(1)}"]]}""",
            )
        for ((what, axes) in bad) {
            assertFailsWith<IllegalArgumentException>(
                what,
            ) { DistrustCondition.parse(json(axes)) }
        }
        for ((what, axes) in mapOf("out of order" to "[2,1]", "twice" to "[1,1]")) {
            assertFailsWith<IllegalArgumentException>(what) {
                DistrustCondition.parse(json("""{"leaf.lifetimeSeconds":$axes}""", "\"a\""))
            }
        }
        // Two neighbours with one answer are one range; two that are not neighbours stay.
        assertFailsWith<IllegalArgumentException> {
            DistrustCondition.parse(json("""{"leaf.lifetimeSeconds":[1,2]}""", "\"c\""))
        }
    }

    @Test
    fun `condition bounds at the ends of what a fact can be`() {
        fun compiled(
            fact: String,
            literal: Long,
            matches: (Long) -> Boolean,
        ) = DistrustCondition.compiled("x", mapOf(fact to setOf(literal))) { matches(it.getValue(fact) as Long) }
        val last = 253_402_300_799
        assertTrue("[$last]" in compiled("leaf.notBefore", last) { it >= last }.toJson())
        assertTrue("[1]" in compiled("leaf.lifetimeSeconds", 0) { it > 0 }.toJson())
        assertTrue("[1]" in compiled("leaf.lifetimeSeconds", 0) { it == 0L }.toJson())
        assertTrue(
            "[${Long.MAX_VALUE}]" in compiled("leaf.lifetimeSeconds", Long.MAX_VALUE) { it == Long.MAX_VALUE }.toJson(),
        )
        // Always true, or never: no value is below 0, or a time after 9999.
        assertFailsWith<IllegalArgumentException> { compiled("leaf.lifetimeSeconds", 0) { it >= 0 } }
        assertFailsWith<IllegalArgumentException> { compiled("leaf.lifetimeSeconds", 0) { it < 0 } }
        assertFailsWith<IllegalArgumentException> { compiled("leaf.notBefore", last) { it > last } }
        assertFailsWith<IllegalArgumentException> {
            compiled("leaf.lifetimeSeconds", Long.MAX_VALUE) {
                it <=
                    Long.MAX_VALUE
            }
        }
    }

    private fun DistrustCondition.at(host: String?): Answer =
        distrusts(KeyFacts.UNKNOWN, isIssuer = false, LeafFacts.UNKNOWN, RootFacts.UNKNOWN, host)

    @Test
    fun `condition a host belongs to its name, else to the longest suffix it is within, else to the rest`() {
        val nested =
            HostTables.compiled("*.corp.example", "*.a.corp.example", "x.a.corp.example", "corp.example") {
                val inside = HostTables.within(it, "corp.example") && !HostTables.within(it, "a.corp.example")
                (inside && it != "corp.example") || it == "x.a.corp.example"
            }
        // Two entries that answer as the rest does, since the suffix around them does not.
        assertTrue(
            "\"host.dns\":[[\"*.a.corp.example\",\"corp.example\"],[\"*.corp.example\",\"x.a.corp.example\"]]}," +
                "\"distrusts\":\"4\"}" in nested.toJson(),
            nested.toJson(),
        )
        for ((host, distrusted) in mapOf(
            "corp.example" to false,
            "b.corp.example" to true,
            "a.b.corp.example" to true,
            "a.corp.example" to false,
            "b.a.corp.example" to false,
            "x.a.corp.example" to true,
            "y.x.a.corp.example" to false,
            "xa.corp.example" to true,
            "evilcorp.example" to false,
            "corp.example.test" to false,
            "example" to false,
            "192.0.2.1" to false,
            "::1" to false,
        )) {
            assertEquals(all(distrusted), nested.at(host), host)
        }
        assertEquals(Answer.SOME, nested.at(null))
        assertEquals(Answer.SOME, nested.at("b.corp.example:443"))
    }

    @Test
    fun `condition a host entry is listed only where its hosts would answer otherwise without it`() {
        fun axes(
            vararg literals: String,
            matches: (String) -> Boolean,
        ) = HostTables
            .compiled(*literals, matches = matches)
            .toJson()
            .substringAfter("\"axes\":{")
            .substringBefore("}")
        val corp = { host: String -> HostTables.within(host, "corp.example") }
        assertEquals("\"host.dns\":[[\"*.corp.example\"]]", axes("*.corp.example", matches = corp))
        assertEquals(
            "\"host.dns\":[[\"*.corp.example\"]]",
            axes(
                "*.corp.example",
                "corp.example",
                "a.corp.example",
                "*.b.corp.example",
                "*.example",
                "c.test",
                matches = corp,
            ),
        )
        assertEquals(
            "\"host.dns\":[[\"*.corp.example\"],[\"a.corp.example\"]]",
            axes("*.corp.example", "a.corp.example", "b.corp.example") { corp(it) && it != "a.corp.example" },
        )
        // Below a suffix that is left out, an entry is held against the one around that.
        assertEquals(
            "\"host.dns\":[[\"a.b.corp.example\"]]",
            axes("*.corp.example", "*.b.corp.example", "a.b.corp.example") { it == "a.b.corp.example" },
        )
    }

    @Test
    fun `condition parse refuses hosts the compiler does not write`() {
        val good =
            listOf(
                """[["a.example"]]""",
                """[["*.example"]]""",
                """[["*.example","a.test"]]""",
                """[["_a.xn--b.3com"]]""",
            )
        for (hosts in good) {
            val text = json("""{"host.dns":$hosts}""")
            assertEquals(text, DistrustCondition.parse(text).toJson())
        }
        DistrustCondition.parse(json("""{"host.dns":[["*.corp.example"],["a.corp.example"]]}"""))
        val names =
            listOf(
                "",
                "*",
                "*.",
                "*.*.example",
                "a.*.example",
                "*a.example",
                ".example",
                "A.example",
                "a.example.",
                "a.example:443",
                "a..example",
                "b\u00fccher.example",
                "192.0.2.1",
                "*.192.0.2.1",
                "::1",
                "1.2.3",
                "a".repeat(64),
                "a.".repeat(127),
            )
        for (name in names) {
            assertFailsWith<IllegalArgumentException>(name) {
                DistrustCondition.parse(json("""{"host.dns":[["$name"]]}"""))
            }
        }
        for ((axes, distrusts) in listOf(
            // An entry too many: as the suffix around it, as the rest with none around it, and in a group of the rest's.
            """[["*.corp.example","a.corp.example"]]""" to "8",
            """[["*.corp.example"],["a.example"]]""" to "8",
            """[["a.example"]]""" to "0",
            // Not in order, not together, twice.
            """[["a.corp.example"],["*.corp.example"]]""" to "4",
            """[["b.example","a.example"]]""" to "8",
            """[["a.example"],["b.example"]]""" to "c",
            """[["a.example","a.example"]]""" to "8",
            """[[]]""" to "8",
            """[]""" to "8",
            """["a.example"]""" to "8",
            """[false,true]""" to "8",
        )) {
            assertFailsWith<IllegalArgumentException>(axes) {
                DistrustCondition.parse(json("""{"host.dns":$axes}""", "\"$distrusts\""))
            }
        }
    }

    @Test
    fun `condition a literal that is no host is refused, listed in the table or not`() {
        for (literal in listOf("A.example", "a.example.", "192.0.2.1", "a.example:443", "*.*.example", "")) {
            val e =
                assertFailsWith<IllegalArgumentException>(literal) {
                    HostTables.compiled("a.example", literal) { it == "a.example" }
                }
            assertTrue("host.dns" in e.message.orEmpty() && "DNS name" in e.message.orEmpty(), e.message)
        }
    }

    @Test
    fun `condition a suffix has at most 250 characters, so that more names are below it than a text can list`() {
        val longest = HostTables.name(250)
        assertEquals(Answer.ALL, HostTables.compiled("*.$longest") { it == "*.$longest" }.at("ab.$longest"))
        DistrustCondition.parse(json("""{"host.dns":[["*.$longest"]]}"""))
        for (length in 251..253) {
            val name = HostTables.name(length)
            val e =
                assertFailsWith<IllegalArgumentException>("$length") {
                    HostTables.compiled("*.$name") { HostTables.within(it, name) }
                }
            assertTrue("250" in e.message.orEmpty() && "==" in e.message.orEmpty(), e.message)
            assertFailsWith<IllegalArgumentException>("$length") {
                DistrustCondition.parse(json("""{"host.dns":[["*.$name"]]}"""))
            }
            // As a name it is one.
            assertEquals(Answer.ALL, HostTables.compiled(name) { it == name }.at(name))
            DistrustCondition.parse(json("""{"host.dns":[["$name"]]}"""))
        }
        assertFailsWith<IllegalArgumentException> { HostTables.compiled(HostTables.name(254)) { it != "" } }
    }

    @Test
    fun `condition a leaf is distrusted under every root for one host and not for another`() {
        val pinned =
            DistrustCondition.compiled("x", mapOf("host.dns" to setOf("a.example"), "root.spkiSha256" to setOf(A))) {
                it["host.dns"] == "a.example" || it["root.spkiSha256"] == A
            }

        fun always(host: String?) = pinned.distrustsUnderEveryRoot(KeyFacts.UNKNOWN, LeafFacts.UNKNOWN, host)
        assertEquals(listOf(true, false, false, true), listOf("a.example", "b.example", "::1", null).map(::always))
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
