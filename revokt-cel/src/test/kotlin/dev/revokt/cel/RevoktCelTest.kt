// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.cel

import dev.cel.common.types.SimpleType
import dev.cel.compiler.CelCompilerFactory
import dev.cel.runtime.CelRuntimeFactory
import dev.revokt.DistrustCondition
import dev.revokt.KeyAlgorithm
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Spec §4.1 "The language": what [RevoktCel.compile] accepts, refuses and writes. */
class RevoktCelTest {
    /** One of the 44 inputs. */
    private class Input(
        val key: String,
        val isIssuer: Boolean,
        val isSystem: Boolean,
    ) {
        val position = (if (isIssuer) "ISSUER_" else "LEAF_") + (if (isSystem) "SYSTEM" else "ADDED")
        val facts = mapOf("cert.key" to key, "cert.isIssuer" to isIssuer, "root.isSystem" to isSystem)
    }

    private val inputs =
        KeyAlgorithm.entries.flatMap { key ->
            listOf(false, true).flatMap { issuer -> listOf(true, false).map { Input(key.name, issuer, it) } }
        }

    /** The `distrusts` member for a condition that is true for the inputs [matches] accepts. */
    private fun distrusts(matches: (Input) -> Boolean): String =
        inputs
            .filter(matches)
            .groupBy({ it.key }, { it.position })
            .entries
            .joinToString(
                ",",
                "\"distrusts\":{",
                "}}",
            ) { (key, at) -> "\"$key\":[${at.joinToString(",") { "\"$it\"" }}]" }

    private fun table(condition: DistrustCondition): String =
        condition.toJson().let { it.substring(it.lastIndexOf("\"distrusts\":")) }

    @Test
    fun `cel compiles the two examples`() {
        val issuers = RevoktCel.compile("""cert.isIssuer && root.isSystem && cert.key == "EC_P256"""")
        assertEquals(
            """{"conditionFormat":1,"facts":1,""" +
                """"expression":"cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"",""" +
                """"distrusts":{"EC_P256":["ISSUER_SYSTEM"]}}""",
            issuers.toJson(),
        )
        val anywhere = RevoktCel.compile("""cert.key == "EC_P256"""")
        assertEquals(distrusts { it.key == "EC_P256" }, table(anywhere))
        assertEquals(anywhere, DistrustCondition.parse(anywhere.toJson()))
    }

    @Test
    fun `cel compiles each construct of the language`() {
        val accepted =
            mapOf<String, (Input) -> Boolean>(
                """cert.isIssuer && !(cert.key in ["RSA", "EC_P384", "ML_DSA"])""" to
                    { it.isIssuer && it.key !in setOf("RSA", "EC_P384", "ML_DSA") },
                """root.isSystem ? cert.key == "RSA" : cert.isIssuer""" to
                    { if (it.isSystem) it.key == "RSA" else it.isIssuer },
                """cert.isIssuer == true || cert.key != "RSA"""" to { it.isIssuer || it.key != "RSA" },
                """cert.key in ["RSA"] && [cert.isIssuer, false] == [true, false]""" to
                    { it.key == "RSA" && it.isIssuer },
                "!!cert.isIssuer" to { it.isIssuer },
                "!!!(cert).isIssuer" to { !it.isIssuer },
                // String literals in CEL's other forms: the check sees the value, whatever its spelling.
                "cert.key in [r'RSA', 'ED\\x34\\u00348', \"\"\"ML_DSA\"\"\"]" to
                    { it.key in setOf("RSA", "ED448", "ML_DSA") },
                "cert.key == 'ED448' // a comment\n" to { it.key == "ED448" },
                "cert.isIssuer" to { it.isIssuer },
            )
        for ((expression, matches) in accepted) {
            assertEquals(distrusts(matches), table(RevoktCel.compile(expression)), expression)
        }
    }

    @Test
    fun `cel refuses an expression outside the language`() {
        val refused =
            listOf(
                // Does not parse.
                "",
                "cert.isIssuer &&",
                "(".repeat(2_000),
                "!".repeat(1_001) + "cert.isIssuer &&",
                // Does not type-check to bool.
                "cert.key",
                "\"RSA\"",
                "cert",
                "cert.kee == \"RSA\"",
                "cert.isissuer",
                "leaf.isSystem",
                "cert.key == true",
                "cert.key in [true, \"RSA\"]",
                "cert.isIssuer && cert.key",
                // Macros, functions, operators, literals and names that are not the language's.
                "has(cert.key)",
                "[\"RSA\"].exists(k, k == cert.key)",
                "cert.key.startsWith(\"RSA\")",
                "cert.key.matches(\"RSA\")",
                "size(cert.key) == 3",
                "cert.key < \"RSA\"",
                "cert.key + \"RSA\" == \"RSA\"",
                // What the parser or the checker could rewrite to an expression of the language.
                "-cert.isIssuer",
                "--cert.isIssuer",
                "--cert.key == \"RSA\"",
                "cert.isIssuer && --(cert.key) == \"RSA\"",
                ".cert.isIssuer",
                "cert.`isIssuer`",
                "cert.key == [\"RSA\"][0]",
                "cert.isIssuer && 1 == 1",
                "cert.isIssuer && 1.5 == 1.5",
                "cert.isIssuer && b\"a\" == b\"a\"",
                "cert.isIssuer && null == null",
                "cert.isIssuer && {\"RSA\": true} == {\"RSA\": true}",
                "cert.isIssuer && type(cert.key) == string",
                "cert.isIssuer && string == string",
                "dyn(cert.isIssuer)",
                // Not a KeyAlgorithm name.
                "cert.key == \"EC_P265\"",
                "cert.key == \"rsa\"",
                "cert.key in [\"RSA\", \"\"]",
                "cert.isIssuer || \"x\" == \"x\"",
                // Distrusts nothing, or everything.
                "false",
                "true",
                "cert.key == \"RSA\" && cert.key == \"ED448\"",
                "cert.key != \"EC_UNNAMED\"",
                // Ill-formed Unicode.
                "cert.isIssuer // \ud800",
            )
        for (expression in refused) {
            assertFailsWith<IllegalArgumentException>(expression.take(80)) { RevoktCel.compile(expression) }
        }
    }

    @Test
    fun `cel says what is wrong with a misspelt name`() {
        val fact = assertFailsWith<IllegalArgumentException> { RevoktCel.compile("cert.isissuer") }
        assertTrue("isissuer" in fact.message.orEmpty() || "cert" in fact.message.orEmpty(), fact.message)
        val name = assertFailsWith<IllegalArgumentException> { RevoktCel.compile("cert.key == \"EC_P265\"") }
        assertTrue("EC_P265" in name.message.orEmpty() && "EC_P256" in name.message.orEmpty(), name.message)
    }

    @Test
    fun `cel reads 4 KiB of UTF-8 and no more`() {
        val expression = "cert.isIssuer //"
        val fits = expression + "a".repeat(4_096 - expression.length)
        assertEquals(RevoktCel.compile("cert.isIssuer"), RevoktCel.compile(fits))
        assertFailsWith<IllegalArgumentException> { RevoktCel.compile(fits + "a") }
        assertFailsWith<IllegalArgumentException> { RevoktCel.compile(fits.dropLast(1) + "\u00e9") }
    }

    @Test
    fun `cel reads an expression 250 levels deep and no deeper`() {
        // cert.isIssuer is two levels: the name, and the selection from it.
        assertEquals(RevoktCel.compile("cert.isIssuer"), RevoktCel.compile("!".repeat(248) + "cert.isIssuer"))
        for (more in listOf(249, 600, 4_000)) {
            assertFailsWith<IllegalArgumentException>("$more") { RevoktCel.compile("!".repeat(more) + "cert.isIssuer") }
        }
        assertFailsWith<IllegalArgumentException> {
            RevoktCel.compile("!!!(".repeat(200) + "cert.isIssuer" + ")".repeat(200))
        }
        assertFailsWith<IllegalArgumentException> { RevoktCel.compile("cert.isIssuer" + " == true".repeat(260)) }
    }

    @Test
    fun `cel refuses an expression whose escaped JSON is over 16 KiB`() {
        assertFailsWith<IllegalArgumentException> { RevoktCel.compile("cert.isIssuer // " + "\u0001".repeat(3_000)) }
    }

    @Test
    fun `cel table equals direct evaluation on all 44 inputs for generated expressions`() {
        val compiler =
            CelCompilerFactory
                .standardCelCompilerBuilder()
                .addVar("cert.key", SimpleType.STRING)
                .addVar("cert.isIssuer", SimpleType.BOOL)
                .addVar("root.isSystem", SimpleType.BOOL)
                .build()
        val runtime = CelRuntimeFactory.plannerRuntimeBuilder().build()
        var compiled = 0
        for (seed in 0 until 500) {
            val generated = Generator(Random(seed)).bool(4)
            val what = "seed $seed: ${generated.text}"
            val program = runtime.createProgram(compiler.compile(generated.text).ast)
            val direct = inputs.associateWith { program.eval(it.facts) as Boolean }
            // The generator's own reading of the expression, so that CEL is not the only witness.
            for ((input, answer) in direct) assertEquals(generated.value(input), answer, "$what on ${input.facts}")
            val condition =
                try {
                    RevoktCel.compile(generated.text)
                } catch (_: IllegalArgumentException) {
                    null
                }
            // Refused exactly when no key, or every key, is distrusted once EC_UNNAMED takes any EC name's answer.
            val curves = KeyAlgorithm.entries.map { it.name }.filter { it.startsWith("EC_") }
            val curveAt = inputs.filter { it.key in curves && direct.getValue(it) }.map { it.position }.toSet()
            val effective = inputs.map { if (it.key == "EC_UNNAMED") it.position in curveAt else direct.getValue(it) }
            assertEquals(true in effective && false in effective, condition != null, what)
            if (condition != null) {
                assertEquals(distrusts(direct::getValue), table(condition), what)
                compiled++
            }
        }
        assertTrue(compiled > 250, "only $compiled of 500 expressions compiled")
    }

    /** An expression of the language, with its value on an input. */
    private class Generated<T>(
        val text: String,
        val value: (Input) -> T,
    )

    private class Generator(
        private val random: Random,
    ) {
        fun bool(depth: Int): Generated<Boolean> =
            if (depth == 0 || random.nextInt(11) < 5) {
                leaf()
            } else {
                when (random.nextInt(6)) {
                    0 -> bool(depth - 1).let { a -> Generated("!(${a.text})") { !a.value(it) } }
                    1 -> join("&&", depth) { a, b -> a && b }
                    2 -> join("||", depth) { a, b -> a || b }
                    3 -> compare(bool(depth - 1), bool(depth - 1)) { a, b -> a == b }
                    4 -> choose(bool(depth - 1), bool(depth - 1), bool(depth - 1))
                    else -> compare(string(depth - 1), string(depth - 1)) { a, b -> a == b }
                }
            }

        private fun leaf(): Generated<Boolean> =
            when (random.nextInt(5)) {
                0 -> Generated("cert.isIssuer") { it.isIssuer }
                1 -> Generated("root.isSystem") { it.isSystem }
                2, 3 -> compare(string(0), string(0)) { a, b -> a == b }
                else -> membership()
            }

        private fun string(depth: Int): Generated<String> =
            when (random.nextInt(if (depth == 0) 3 else 4)) {
                0, 1 -> {
                    Generated("cert.key") { it.key }
                }

                2 -> {
                    KeyAlgorithm.entries
                        .random(random)
                        .name
                        .let { name -> Generated("\"$name\"") { name } }
                }

                else -> {
                    choose(bool(depth - 1), string(depth - 1), string(depth - 1))
                }
            }

        private fun membership(): Generated<Boolean> {
            val names =
                KeyAlgorithm.entries
                    .shuffled(random)
                    .take(random.nextInt(1, 6))
                    .map { it.name }
            return Generated("cert.key in ${names.joinToString(", ", "[", "]") { "\"$it\"" }}") { it.key in names }
        }

        private fun <T> compare(
            a: Generated<T>,
            b: Generated<T>,
            equal: (T, T) -> Boolean,
        ): Generated<Boolean> =
            if (random.nextBoolean()) {
                Generated("(${a.text}) == (${b.text})") { equal(a.value(it), b.value(it)) }
            } else {
                Generated("(${a.text}) != (${b.text})") { !equal(a.value(it), b.value(it)) }
            }

        private fun join(
            operator: String,
            depth: Int,
            of: (Boolean, Boolean) -> Boolean,
        ): Generated<Boolean> {
            val a = bool(depth - 1)
            val b = bool(depth - 1)
            return Generated("(${a.text}) $operator (${b.text})") { of(a.value(it), b.value(it)) }
        }

        private fun <T> choose(
            condition: Generated<Boolean>,
            a: Generated<T>,
            b: Generated<T>,
        ): Generated<T> =
            Generated("((${condition.text}) ? (${a.text}) : (${b.text}))") {
                if (condition.value(it)) a.value(it) else b.value(it)
            }
    }
}
