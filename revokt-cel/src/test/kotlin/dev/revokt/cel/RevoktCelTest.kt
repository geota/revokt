// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.cel

import dev.cel.common.CelFunctionDecl
import dev.cel.common.CelOverloadDecl
import dev.cel.common.types.SimpleType
import dev.cel.compiler.CelCompilerFactory
import dev.cel.runtime.CelFunctionBinding
import dev.cel.runtime.CelRuntime
import dev.cel.runtime.CelRuntimeFactory
import dev.revokt.DistrustCondition
import dev.revokt.KeyAlgorithm
import org.junit.jupiter.api.Timeout
import java.time.Instant
import java.util.concurrent.TimeUnit
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** [assertEquals], with a message made for a wrong answer only: a generated test asks for many thousands of answers. */
internal inline fun assertAnswer(
    expected: Boolean,
    actual: Boolean,
    message: () -> String,
) {
    if (expected != actual) assertEquals(expected, actual, message())
}

/** cel-java itself, over every fact, with a `dnsWithin` in other words than [RevoktCel]'s. */
private object Cel {
    private val COMPILER =
        CelCompilerFactory
            .standardCelCompilerBuilder()
            .addVar("cert.key", SimpleType.STRING)
            .addVar("cert.spkiSha256", SimpleType.STRING)
            .addVar("cert.isIssuer", SimpleType.BOOL)
            .addVar("root.isSystem", SimpleType.BOOL)
            .addVar("cert.rsaBits", SimpleType.INT)
            .addVar("leaf.notBefore", SimpleType.TIMESTAMP)
            .addVar("leaf.lifetimeSeconds", SimpleType.INT)
            .addVar("root.spkiSha256", SimpleType.STRING)
            .addVar("host.dns", SimpleType.STRING)
            .addFunctionDeclarations(
                CelFunctionDecl.newFunctionDeclaration(
                    "dnsWithin",
                    CelOverloadDecl.newGlobalOverload("within", SimpleType.BOOL, SimpleType.STRING, SimpleType.STRING),
                ),
            ).build()
    private val WITHIN =
        CelFunctionBinding.from("within", String::class.java, String::class.java) { host, suffix ->
            ".$host".endsWith(".$suffix")
        }
    private val RUNTIME =
        CelRuntimeFactory
            .plannerRuntimeBuilder()
            .addFunctionBindings(CelFunctionBinding.fromOverloads("dnsWithin", WITHIN))
            .build()

    fun program(expression: String): CelRuntime.Program = RUNTIME.createProgram(COMPILER.compile(expression).ast)
}

/** Spec §4.1 "The language": what [RevoktCel.compileDistrustCondition] accepts, refuses and writes. */
class RevoktCelTest {
    /** One value of each fact, [hash] null for a key no expression here names. */
    private class Input(
        val key: String,
        val isIssuer: Boolean,
        val isSystem: Boolean,
        val hash: String?,
        val bits: Long = 0,
        val from: Long = 0,
        val lifetime: Long = 0,
        val root: String? = null,
        val host: String = "other.test",
    ) {
        val facts =
            mapOf(
                "cert.key" to key,
                "cert.isIssuer" to isIssuer,
                "root.isSystem" to isSystem,
                "cert.spkiSha256" to (hash ?: "f".repeat(64)),
                "cert.rsaBits" to bits,
                "leaf.notBefore" to Instant.ofEpochSecond(from),
                "leaf.lifetimeSeconds" to lifetime,
                "root.spkiSha256" to (root ?: "f".repeat(64)),
                "host.dns" to host,
            )
    }

    private val inputs =
        KeyAlgorithm.entries.flatMap { key ->
            listOf(false, true).flatMap { issuer ->
                listOf(true, false).flatMap { system -> (HASHES + null).map { Input(key.name, issuer, system, it) } }
            }
        }

    /**
     * A value on each side of every number and time an expression of [Generator.valued] names, and that itself, with a key
     * of each kind it tells apart; a key that is not RSA has every length too, which no condition can tell.
     */
    private val valued =
        listOf("RSA", "EC_P256", "ED448").flatMap { key ->
            listOf(false, true).flatMap { issuer ->
                listOf(false, true).flatMap { system ->
                    near(BITS).flatMap { bits ->
                        near(TIMES).flatMap { from ->
                            near(LIVES).flatMap { life ->
                                HASH_PAIRS.map { (hash, root) ->
                                    Input(key, issuer, system, hash, bits, from, life, root)
                                }
                            }
                        }
                    }
                }
            }
        }

    /** Each host named, one below it and one that only ends alike, under each value of three other facts. */
    private val hosted =
        (SUFFIXES + NAMES).flatMap { listOf(it, "x.$it", "evil$it") }.plus("other.test").distinct().flatMap { h ->
            listOf(false, true).flatMap { issuer ->
                listOf(A, null).flatMap { root ->
                    listOf("RSA", "ED448").map { Input(it, issuer, true, null, root = root, host = h) }
                }
            }
        }

    private fun near(literals: List<Long>): List<Long> = literals.flatMap { listOf(it - 1, it, it + 1) }

    /** The compiled form read by its definition (spec §4.1), apart from the engine's reader: the answer for an input. */
    private class Table(
        json: String,
    ) {
        private val axes = json.substringAfterLast("\"axes\":{").substringBefore("},\"distrusts\"")
        private val hex = json.substringAfterLast("\"distrusts\":\"").removeSuffix("\"}")
        private val keys = groups("cert.key")
        private val hashes = groups("cert.spkiSha256")
        private val roots = groups("root.spkiSha256")
        private val hosts = groups("host.dns")

        /** The first values of a number's ranges but the first range's. */
        private fun starts(fact: String): List<Long>? =
            axes
                .substringAfter("\"$fact\":[", "")
                .substringBefore("]")
                .takeIf { it.isNotEmpty() }
                ?.split(",")
                ?.map { it.toLong() }

        private val numbers = listOf("cert.rsaBits", "leaf.notBefore", "leaf.lifetimeSeconds").map(::starts)

        private fun groups(fact: String): List<List<String>>? =
            axes
                .substringAfter(
                    "\"$fact\":[[",
                    "",
                ).substringBefore("]]")
                .takeIf { it.isNotEmpty() }
                ?.split("],[")
                ?.map {
                    it.split(",").map { name -> name.trim('"') }
                }

        /** The one of [listed] that [host] belongs to: its own name, else the longest suffix around it. */
        private fun entry(
            listed: List<String>,
            host: String,
        ): String? {
            val around = generateSequence(host) { it.substringAfter('.', "").ifEmpty { null } }
            return (sequenceOf(host) + around.map { "*.$it" }).firstOrNull { it in listed }
        }

        fun answer(input: Input): Boolean {
            var at = 0

            fun axis(
                size: Int,
                group: Int,
            ) {
                at = at * size + group
            }

            fun names(
                groups: List<List<String>>,
                value: String?,
            ) = axis(groups.size + 1, groups.indexOfFirst { value in it }.let { if (it < 0) groups.size else it })
            keys?.let { names(it, input.key) }
            for ((bool, value) in listOf("cert.isIssuer" to input.isIssuer, "root.isSystem" to input.isSystem)) {
                if ("\"$bool\":[false,true]" in axes) axis(2, if (value) 1 else 0)
            }
            hashes?.let { names(it, input.hash) }
            for ((starts, value) in numbers.zip(listOf(input.bits, input.from, input.lifetime))) {
                starts?.let { axis(it.size + 1, it.count { start -> start <= value }) }
            }
            roots?.let { names(it, input.root) }
            hosts?.let { names(it, entry(it.flatten(), input.host)) }
            return hex[at / 4].digitToInt(16) and (8 shr at % 4) != 0
        }
    }

    private fun assertAnswers(
        expression: String,
        matches: (Input) -> Boolean,
    ) {
        val table = Table(RevoktCel.compileDistrustCondition(expression).toJson())
        for (input in inputs) assertAnswer(matches(input), table.answer(input)) { "$expression on ${input.facts}" }
    }

    @Test
    fun `cel compiles the two examples`() {
        val issuers = RevoktCel.compileDistrustCondition("""cert.isIssuer && root.isSystem && cert.key == "EC_P256"""")
        assertEquals(
            """{"conditionFormat":1,"facts":1,""" +
                """"expression":"cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"",""" +
                """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},""" +
                """"distrusts":"10"}""",
            issuers.toJson(),
        )
        val anywhere = RevoktCel.compileDistrustCondition("""cert.key == "EC_P256"""")
        assertAnswers("""cert.key == "EC_P256"""") { it.key == "EC_P256" }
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
                """cert.spkiSha256 == "$A"""" to { it.hash == A },
                """"$A" != cert.spkiSha256 && cert.key == "RSA"""" to { it.hash != A && it.key == "RSA" },
                """cert.spkiSha256 in ["$B", "$A", "$B"] && !(cert.isIssuer && cert.spkiSha256 == "$B")""" to
                    { it.hash == A || (it.hash == B && !it.isIssuer) },
                """cert.isIssuer && !(cert.key in [])""" to { it.isIssuer },
                """cert.key in ["RSA"] && [cert.isIssuer, false] == [true, false]""" to
                    { it.key == "RSA" && it.isIssuer },
                "!!cert.isIssuer" to { it.isIssuer },
                "!!!(cert).isIssuer" to { !it.isIssuer },
                // String literals in CEL's other forms: the check sees the value, whatever its spelling.
                "cert.key in [r'RSA', 'ED\\x34\\u00348', \"\"\"ML_DSA\"\"\"]" to
                    { it.key in setOf("RSA", "ED448", "ML_DSA") },
                "cert.key == 'ED448' // a comment\n" to { it.key == "ED448" },
                "cert.isIssuer" to { it.isIssuer },
                "cert.isIssuer == root.isSystem" to { it.isIssuer == it.isSystem },
            )
        for ((expression, matches) in accepted) {
            assertAnswers(expression, matches)
        }
    }

    private fun assertCompiled(
        expression: String,
        tail: String,
    ) {
        val json = RevoktCel.compileDistrustCondition(expression).toJson()
        assertTrue(json.endsWith(""""axes":{$tail"}"""), "$expression: $json")
    }

    @Test
    fun `cel compiles numbers, times and the root's key`() {
        val bits = """"cert.key":[["RSA"]],"cert.rsaBits":"""
        val rsa = """cert.key == "RSA" &&"""
        val time = """timestamp("2027-01-01T00:00:00Z")"""
        val at = 1_798_761_600L
        val compiled =
            mapOf(
                "$rsa cert.rsaBits < 2048" to """$bits[2048]},"distrusts":"8""",
                "$rsa 2048 > cert.rsaBits" to """$bits[2048]},"distrusts":"8""",
                "$rsa cert.rsaBits <= 2047" to """$bits[2048]},"distrusts":"8""",
                "$rsa !(cert.rsaBits >= 0x800)" to """$bits[2048]},"distrusts":"8""",
                "$rsa cert.rsaBits > 2048" to """$bits[2049]},"distrusts":"4""",
                "$rsa cert.rsaBits == 2048" to """$bits[2048,2049]},"distrusts":"40""",
                "$rsa cert.rsaBits != 2048" to """$bits[2048,2049]},"distrusts":"a0""",
                "$rsa cert.rsaBits in [2048, 2049, 4096]" to """$bits[2048,2050,4096,4097]},"distrusts":"500""",
                "leaf.notBefore >= $time" to """"leaf.notBefore":[$at]},"distrusts":"4""",
                "$time < leaf.notBefore" to """"leaf.notBefore":[${at + 1}]},"distrusts":"4""",
                "leaf.notBefore in [$time]" to """"leaf.notBefore":[$at,${at + 1}]},"distrusts":"4""",
                "leaf.notBefore > timestamp('1970-01-01T00:00:00Z')" to """"leaf.notBefore":[1]},"distrusts":"4""",
                "leaf.notBefore >= timestamp('9999-12-31T23:59:59Z')" to
                    """"leaf.notBefore":[253402300799]},"distrusts":"4""",
                "leaf.notBefore >= timestamp('2028-02-29T23:59:59Z')" to
                    """"leaf.notBefore":[1835481599]},"distrusts":"4""",
                "leaf.lifetimeSeconds >= 17280000" to """"leaf.lifetimeSeconds":[17280000]},"distrusts":"4""",
                "leaf.lifetimeSeconds == 0" to """"leaf.lifetimeSeconds":[1]},"distrusts":"8""",
                "leaf.lifetimeSeconds == ${Long.MAX_VALUE}" to
                    """"leaf.lifetimeSeconds":[${Long.MAX_VALUE}]},"distrusts":"4""",
                "root.spkiSha256 in ['$B', '$A']" to """"root.spkiSha256":[["$A","$B"]]},"distrusts":"8""",
                "root.spkiSha256 != '$A'" to """"root.spkiSha256":[["$A"]]},"distrusts":"4""",
            )
        for ((expression, tail) in compiled) assertCompiled(expression, tail)
    }

    @Test
    fun `cel compiles the host and the suffixes it is within`() {
        val hosts = """"host.dns":"""
        val compiled =
            mapOf(
                "host.dns == 'api.example.com'" to """$hosts[["api.example.com"]]},"distrusts":"8""",
                "'api.example.com' != host.dns" to """$hosts[["api.example.com"]]},"distrusts":"4""",
                "host.dns in ['b.example', 'a.example']" to """$hosts[["a.example","b.example"]]},"distrusts":"8""",
                "dnsWithin(host.dns, 'corp.example')" to """$hosts[["*.corp.example"]]},"distrusts":"8""",
                "!dnsWithin(host.dns, 'corp.example')" to """$hosts[["*.corp.example"]]},"distrusts":"4""",
                "dnsWithin(host.dns, 'corp.example') == true" to """$hosts[["*.corp.example"]]},"distrusts":"8""",
                "dnsWithin(host.dns, 'corp.example') && host.dns != 'a.corp.example'" to
                    """$hosts[["*.corp.example"],["a.corp.example"]]},"distrusts":"8""",
                "dnsWithin(host.dns, 'corp.example') || dnsWithin(host.dns, 'a.corp.example')" to
                    """$hosts[["*.corp.example"]]},"distrusts":"8""",
                "dnsWithin(host.dns, 'corp.example') && !dnsWithin(host.dns, 'a.corp.example')" to
                    """$hosts[["*.a.corp.example"],["*.corp.example"]]},"distrusts":"4""",
                "!dnsWithin(host.dns, 'corp.example') && host.dns == 'evilcorp.example'" to
                    """$hosts[["evilcorp.example"]]},"distrusts":"8""",
                "!dnsWithin(host.dns, 'corp.example') && dnsWithin(host.dns, 'evilcorp.example')" to
                    """$hosts[["*.evilcorp.example"]]},"distrusts":"8""",
                "dnsWithin(host.dns, 'example') && host.dns == 'example'" to """$hosts[["example"]]},"distrusts":"8""",
            )
        for ((expression, tail) in compiled) assertCompiled(expression, tail)
    }

    @Test
    fun `cel refuses a host that is no DNS name and any other use of dnsWithin`() {
        val names =
            listOf(
                "",
                "API.example.com",
                "api.example.com.",
                "*.example.com",
                ".example.com",
                "a.example:443",
                "192.0.2.1",
                "::1",
                "1.2.3",
                "b\u00fccher.example",
            )
        for (name in names) {
            for (expression in listOf(
                "host.dns == '$name'",
                "host.dns in ['a.test', '$name']",
                "dnsWithin(host.dns, '$name')",
            )) {
                val e =
                    assertFailsWith<IllegalArgumentException>(
                        expression,
                    ) { RevoktCel.compileDistrustCondition(expression) }
                assertTrue("DNS name" in e.message.orEmpty(), e.message)
            }
        }
        for (expression in listOf(
            "host.dns",
            "host.dns == 1",
            "host.dns < 'a.example'",
            "host.dns == cert.key",
            "host.dns.endsWith('.example')",
            "host.dns in 'a.example'",
            "host.ip == '192.0.2.1'",
            "dnsWithin",
            "dnsWithin(host.dns)",
            "dnsWithin(host.dns, 'a.example', 'b.example')",
            "dnsWithin(host.dns, ['a.example'])",
            "dnsWithin(host.dns, host.dns)",
            "dnsWithin(host.dns, cert.key)",
            "dnsWithin(host.dns, 1)",
            "dnsWithin('a.example', host.dns)",
            "dnsWithin('a.example', 'example') || cert.isIssuer",
            "dnsWithin(cert.key, 'RSA')",
            "dnsWithin(cert.key, 'a.example')",
            "dnsWithin(root.spkiSha256, 'a.example')",
            "dnsWithin((cert.isIssuer ? host.dns : 'a.example'), 'example')",
            "dnsWithin(host.dns, timestamp('2027-01-01T00:00:00Z'))",
            "host.dnsWithin('a.example')",
            "host.dns.dnsWithin('a.example')",
            "cert.isIssuer.dnsWithin(host.dns, 'a.example')",
            // Distrusts nothing, or everything.
            "host.dns == 'a.example' && host.dns == 'b.example'",
            "host.dns != 'a.example' || dnsWithin(host.dns, 'example')",
        )) {
            assertFailsWith<IllegalArgumentException>(expression) { RevoktCel.compileDistrustCondition(expression) }
        }
    }

    @Test
    fun `cel refuses a suffix over 250 characters, and says to compare the name`() {
        fun name(length: Int) = "${"a".repeat(63)}.".repeat(3) + "b".repeat(length - 192)
        val longest = RevoktCel.compileDistrustCondition("dnsWithin(host.dns, '${name(250)}')").toJson()
        assertTrue(longest.endsWith(""""axes":{"host.dns":[["*.${name(250)}"]]},"distrusts":"8"}"""), longest)
        for (length in 251..253) {
            val e =
                assertFailsWith<IllegalArgumentException>("$length") {
                    RevoktCel.compileDistrustCondition("dnsWithin(host.dns, '${name(length)}')")
                }
            assertTrue("250" in e.message.orEmpty() && "==" in e.message.orEmpty(), e.message)
            RevoktCel.compileDistrustCondition("host.dns == '${name(length)}'")
        }
        assertFailsWith<IllegalArgumentException> { RevoktCel.compileDistrustCondition("host.dns == '${name(254)}'") }
    }

    @Test
    fun `cel table equals direct evaluation for generated expressions over the host`() {
        val tables = HashMap<List<Boolean>, String>()
        var compiled = 0
        var nested = 0
        for (seed in 0 until 1_200) {
            val generated = Generator(Random(seed), hosted = true).bool(4)
            val what = "seed $seed: ${generated.text}"
            val program = Cel.program(generated.text)
            val expected = hosted.associateWith { program.eval(it.facts) as Boolean }
            // The generator's own reading of the expression, so that CEL is not the only witness.
            for ((input, answer) in expected) assertAnswer(generated.value(input), answer) { "$what on ${input.facts}" }
            val condition =
                try {
                    RevoktCel.compileDistrustCondition(generated.text)
                } catch (_: IllegalArgumentException) {
                    null
                }
            assertEquals(expected.values.toSet().size == 2, condition != null, what)
            if (condition == null) continue
            val json = condition.toJson()
            val table = Table(json)
            for ((input, answer) in expected) assertAnswer(answer, table.answer(input)) { "$what on ${input.facts}" }
            // Equal answers, equal table: the first expression with these answers wrote the same.
            val written = json.substring(json.lastIndexOf("\"axes\":"))
            assertEquals(tables.getOrPut(expected.values.toList()) { written }, written, what)
            assertEquals(condition, DistrustCondition.parse(json), what)
            compiled++
            if (Regex("\\*\\.corp.*\\*\\.a\\.corp|\\*\\.a\\.corp.*\\*\\.corp") in
                written
            ) {
                nested++
            }
        }
        assertTrue(compiled > 300 && nested > 20, "$compiled compiled, $nested with nested suffixes")
    }

    @Test
    fun `cel refuses a number, a time and an order that the language does not have`() {
        val rsa = "cert.isIssuer || cert.key == 'RSA' &&"
        val times =
            listOf(
                "2027-01-01",
                "2027-01-01T00:00:00",
                "2027-01-01T00:00:00z",
                "2027-01-01T00:00:00.5Z",
                "2027-01-01T00:00:00+00:00",
                "2027-01-01T01:00:00+01:00",
                "2027-1-1T00:00:00Z",
                "2027-02-29T00:00:00Z",
                "2027-02-30T00:00:00Z",
                "2027-13-01T00:00:00Z",
                "2027-01-01T24:00:00Z",
                "2016-12-31T23:59:60Z",
                "1969-12-31T23:59:59Z",
                "10000-01-01T00:00:00Z",
                "0000-01-01T00:00:00Z",
                "",
            )
        val refused =
            times.map { "cert.isIssuer && leaf.notBefore >= timestamp('$it')" } +
                listOf(
                    "$rsa cert.rsaBits < -1",
                    "$rsa cert.rsaBits < 2048u",
                    "$rsa cert.rsaBits < 2048.0",
                    "$rsa cert.rsaBits < '2048'",
                    "$rsa cert.rsaBits < 9223372036854775808",
                    "$rsa cert.rsaBits < 2047 + 1",
                    "$rsa cert.rsaBits < int('2048')",
                    "$rsa cert.rsaBits < cert.rsaBits",
                    "$rsa cert.rsaBits < leaf.lifetimeSeconds",
                    "$rsa cert.rsaBits in [2048, -1]",
                    "$rsa cert.rsaBits + 1 < 2048",
                    "leaf.notBefore",
                    "leaf.notBefore >= 1798761600",
                    "leaf.notBefore >= '2027-01-01T00:00:00Z'",
                    "leaf.notBefore >= timestamp(1798761600)",
                    "leaf.notBefore >= timestamp(timestamp('2027-01-01T00:00:00Z'))",
                    "leaf.notBefore >= timestamp(cert.key)",
                    "leaf.notBefore >= leaf.notBefore",
                    "leaf.notBefore >= timestamp('2027-01-01T00:00:00Z') + duration('1s')",
                    "leaf.notBefore.getFullYear() == 2027",
                    "leaf.notBefore in [timestamp(1798761600)]",
                    "leaf.notAfter >= timestamp('2027-01-01T00:00:00Z')",
                    "leaf.lifetimeSeconds > duration('1s')",
                    "cert.isIssuer || timestamp('2027-01-01T00:00:00Z') < timestamp('2027-01-02T00:00:00Z')",
                    "cert.isIssuer || timestamp('2027-01-01T00:00:00Z') == timestamp('2027-01-01T00:00:00Z')",
                    "cert.isIssuer || 1 < 2",
                    "cert.isIssuer || 1 in [1]",
                    "cert.isIssuer < root.isSystem",
                    "cert.isIssuer < true",
                    "root.spkiSha256 == 'AB'",
                    "root.spkiSha256 == cert.spkiSha256",
                    "root.spkiSha256 > '$A'",
                    "'$A' <= cert.spkiSha256",
                    "cert.key >= 'RSA'",
                    // Distrusts nothing, or everything.
                    "leaf.lifetimeSeconds < 0",
                    "leaf.lifetimeSeconds >= 0",
                    "leaf.notBefore > timestamp('9999-12-31T23:59:59Z')",
                )
        for (expression in refused) {
            assertFailsWith<IllegalArgumentException>(expression) { RevoktCel.compileDistrustCondition(expression) }
        }
    }

    @Test
    fun `cel refuses an RSA length that the key's algorithm does not guard`() {
        for (expression in listOf(
            "cert.rsaBits < 2048",
            "cert.isIssuer && cert.rsaBits < 2048",
            "cert.key != \"EC_P256\" && cert.rsaBits < 2048",
            "cert.key in [\"RSA\", \"ML_DSA\"] && cert.rsaBits < 2048",
            "cert.key == \"RSA\" ? cert.isIssuer : cert.rsaBits < 2048",
        )) {
            val e =
                assertFailsWith<IllegalArgumentException>(expression) { RevoktCel.compileDistrustCondition(expression) }
            assertTrue("cert.key == \"RSA\" &&" in e.message.orEmpty(), e.message)
        }
        RevoktCel.compileDistrustCondition("cert.rsaBits < 2048 && cert.key == \"RSA\"")
        RevoktCel.compileDistrustCondition("cert.key != \"RSA\" || cert.rsaBits < 2048")
        RevoktCel.compileDistrustCondition("cert.key == \"RSA\" ? cert.rsaBits < 2048 : cert.isIssuer")
    }

    @Test
    fun `cel counts the combinations of the facts an expression uses, and refuses more than 16384`() {
        // 60 seconds in a row make 62 ranges and 70 numbers apart 141: 8,742 combinations.
        val times = (0..59).joinToString(",") { "timestamp('2027-01-01T00:00:%02dZ')".format(it) }
        val lives = (1..70).joinToString(",") { "${it * 2}" }
        val both = "leaf.notBefore in [$times] && leaf.lifetimeSeconds in [$lives]"
        RevoktCel.compileDistrustCondition(both)
        for ((fact, expression) in mapOf(
            "cert.isIssuer" to "!cert.isIssuer && $both",
            "root.isSystem" to "root.isSystem == true && $both",
            "cert.key" to "cert.key == 'RSA' && $both",
        )) {
            val e = assertFailsWith<IllegalArgumentException>(fact) { RevoktCel.compileDistrustCondition(expression) }
            assertTrue(
                "over 16384" in e.message.orEmpty() && "leaf.lifetimeSeconds has 141" in e.message.orEmpty(),
                e.message,
            )
            assertTrue("$fact has" in e.message.orEmpty(), e.message)
        }
    }

    @Test
    // Seconds on a free machine; a CI runner under load took over the module's 60 s.
    @Timeout(value = 3, unit = TimeUnit.MINUTES)
    fun `cel table equals direct evaluation for generated expressions over every fact`() {
        var compiled = 0
        var unguarded = 0
        for (seed in 0 until 400) {
            val generated = Generator(Random(seed), valued = true).bool(4)
            val what = "seed $seed: ${generated.text}"
            val program = Cel.program(generated.text)
            val direct = valued.associateWith { program.eval(it.facts) as Boolean }
            for ((input, answer) in direct) assertAnswer(generated.value(input), answer) { "$what on ${input.facts}" }
            val others = direct.entries.filter { it.key.key != "RSA" }.groupBy { it.key.facts - "cert.rsaBits" }
            val needsLength = others.values.any { alike -> alike.distinctBy { it.value }.size > 1 }
            val condition =
                try {
                    RevoktCel.compileDistrustCondition(generated.text)
                } catch (_: IllegalArgumentException) {
                    null
                }
            assertEquals(!needsLength && direct.values.toSet().size == 2, condition != null, what)
            if (needsLength) unguarded++
            if (condition == null) continue
            val table = Table(condition.toJson())
            for ((input, answer) in direct) assertAnswer(answer, table.answer(input)) { "$what on ${input.facts}" }
            assertEquals(condition, DistrustCondition.parse(condition.toJson()), what)
            compiled++
        }
        assertTrue(compiled > 200 && unguarded > 20, "$compiled compiled and $unguarded need a length")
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
                // Not a key's hash.
                "cert.spkiSha256 == \"\"",
                "cert.spkiSha256 == \"${"a".repeat(63)}\"",
                "cert.spkiSha256 == \"${"a".repeat(65)}\"",
                "cert.spkiSha256 == \"${"A".repeat(64)}\"",
                "cert.spkiSha256 in [\"$A\", \"${"g".repeat(64)}\"]",
                "cert.spkiSha256 == \"RSA\"",
                "cert.key == \"$A\"",
                // A string fact that is not directly beside a literal, and a literal that is not beside one.
                "cert.key == cert.spkiSha256",
                "cert.key == cert.key",
                "cert.isIssuer && cert.key in [cert.key]",
                "[cert.key] == [\"RSA\"]",
                "cert.key == (cert.isIssuer ? \"RSA\" : \"ED448\")",
                "(cert.isIssuer ? cert.key : \"RSA\") == \"RSA\"",
                "cert.isIssuer || \"RSA\" == \"RSA\"",
                "cert.isIssuer || \"RSA\" in [\"RSA\"]",
                // Distrusts nothing, or everything.
                "false",
                "true",
                "cert.key == \"RSA\" && cert.key == \"ED448\"",
                "cert.key != \"EC_UNNAMED\"",
                "cert.spkiSha256 == \"$A\" && cert.spkiSha256 == \"$B\"",
                // Ill-formed Unicode.
                "cert.isIssuer // \ud800",
            )
        for (expression in refused) {
            assertFailsWith<IllegalArgumentException>(
                expression.take(80),
            ) { RevoktCel.compileDistrustCondition(expression) }
        }
    }

    @Test
    fun `cel says what is wrong with a misspelt name`() {
        val fact = assertFailsWith<IllegalArgumentException> { RevoktCel.compileDistrustCondition("cert.isissuer") }
        assertTrue("isissuer" in fact.message.orEmpty() || "cert" in fact.message.orEmpty(), fact.message)
        val name =
            assertFailsWith<IllegalArgumentException> { RevoktCel.compileDistrustCondition("cert.key == \"EC_P265\"") }
        assertTrue("EC_P265" in name.message.orEmpty() && "EC_P256" in name.message.orEmpty(), name.message)
        val hash =
            assertFailsWith<IllegalArgumentException> {
                RevoktCel.compileDistrustCondition(
                    "cert.spkiSha256 == \"AB\"",
                )
            }
        assertTrue("64 lowercase hex" in hash.message.orEmpty(), hash.message)
    }

    @Test
    fun `cel reads 4 KiB of UTF-8 and no more`() {
        val expression = "cert.isIssuer //"
        val fits = expression + "a".repeat(4_096 - expression.length)
        assertEquals(RevoktCel.compileDistrustCondition("cert.isIssuer"), RevoktCel.compileDistrustCondition(fits))
        assertFailsWith<IllegalArgumentException> { RevoktCel.compileDistrustCondition(fits + "a") }
        assertFailsWith<IllegalArgumentException> { RevoktCel.compileDistrustCondition(fits.dropLast(1) + "\u00e9") }
    }

    @Test
    fun `cel reads an expression 250 levels deep and no deeper`() {
        // A comparison and what it compares are two levels, and a list is one more.
        for ((compared, most) in listOf(
            "(cert.key == \"RSA\")" to 248,
            "(\"RSA\" != cert.key)" to 248,
            "(cert.isIssuer == true)" to 248,
            "(cert.key in [\"RSA\"])" to 247,
            "(leaf.lifetimeSeconds < 60)" to 248,
            "(leaf.notBefore < timestamp('2027-01-01T00:00:00Z'))" to 247,
            "(host.dns == 'a.example')" to 248,
            "dnsWithin(host.dns, 'a.example')" to 248,
            "(leaf.notBefore in [timestamp('2027-01-01T00:00:00Z')])" to 246,
        )) {
            RevoktCel.compileDistrustCondition("!".repeat(most) + compared)
            assertFailsWith<IllegalArgumentException>(compared) {
                RevoktCel.compileDistrustCondition("!".repeat(most + 1) + compared)
            }
        }
        // A fact is one level.
        assertEquals(
            RevoktCel.compileDistrustCondition("!cert.isIssuer"),
            RevoktCel.compileDistrustCondition("!".repeat(249) + "cert.isIssuer"),
        )
        for (more in listOf(250, 600, 4_000)) {
            assertFailsWith<IllegalArgumentException>("$more") {
                RevoktCel.compileDistrustCondition("!".repeat(more) + "cert.isIssuer")
            }
        }
        assertFailsWith<IllegalArgumentException> {
            RevoktCel.compileDistrustCondition("!!!(".repeat(200) + "cert.isIssuer" + ")".repeat(200))
        }
        assertFailsWith<IllegalArgumentException> {
            RevoktCel.compileDistrustCondition("cert.isIssuer" + " == true".repeat(260))
        }
    }

    @Test
    fun `cel refuses an expression whose escaped JSON is over 16 KiB`() {
        assertFailsWith<IllegalArgumentException> {
            RevoktCel.compileDistrustCondition("cert.isIssuer // " + "\u0001".repeat(3_000))
        }
    }

    @Test
    fun `cel writes one table for equal answers, whatever the expression`() {
        val same =
            listOf(
                listOf(
                    """cert.spkiSha256 == "$A" || cert.spkiSha256 == "$B"""",
                    """cert.spkiSha256 in ["$B", "$A"]""",
                    """!(cert.spkiSha256 != "$A" && cert.spkiSha256 != "$B") || cert.spkiSha256 == "$C" && false""",
                ),
                listOf(
                    """cert.isIssuer""",
                    """cert.isIssuer && (root.isSystem || !root.isSystem) || cert.key == "RSA" && cert.isIssuer""",
                ),
                listOf("""cert.key == "RSA"""", """!(cert.key != "RSA") && root.isSystem || cert.key == "RSA""""),
            )
        for (expressions in same) {
            assertEquals(
                1,
                expressions.map { RevoktCel.compileDistrustCondition(it) }.toSet().size,
                expressions[0],
            )
        }
        val blocked = RevoktCel.compileDistrustCondition("""cert.spkiSha256 in ["$B", "$A"]""").toJson()
        assertTrue(blocked.endsWith(""""axes":{"cert.spkiSha256":[["$A","$B"]]},"distrusts":"8"}"""), blocked)
    }

    @Test
    fun `cel compiles as many key hashes as an expression can hold`() {
        val hashes = List(59) { it.toString(16).padStart(64, '0') }
        val list =
            RevoktCel
                .compileDistrustCondition(
                    "cert.spkiSha256 in ${hashes.joinToString(",", "[", "]") { "'$it'" }}",
                ).toJson()
        assertTrue(list.endsWith(""""distrusts":"8"}"""), "a list is one group")
        // Three hashes for each algorithm a name lists.
        val names = KeyAlgorithm.entries.map { it.name }.filter { it != "UNKNOWN" }
        val each = hashes.take(30).mapIndexed { i, h -> "cert.key=='${names[i % 10]}'&&cert.spkiSha256=='$h'" }
        val table = Table(RevoktCel.compileDistrustCondition(each.joinToString("||")).toJson())
        assertTrue(table.answer(Input(names[7], true, true, hashes[17])))
        assertTrue(!table.answer(Input(names[7], true, true, hashes[18])))
    }

    @Test
    fun `cel table equals direct evaluation on every input for generated expressions`() {
        val curves = KeyAlgorithm.entries.map { it.name }.filter { it.startsWith("EC_") }
        val tables = HashMap<List<Boolean>, String>()
        var compiled = 0
        for (seed in 0 until 1_000) {
            val generated = Generator(Random(seed)).bool(4)
            val what = "seed $seed: ${generated.text}"
            val program = Cel.program(generated.text)
            val direct = inputs.associateWith { program.eval(it.facts) as Boolean }
            // The generator's own reading of the expression, so that CEL is not the only witness.
            for ((input, answer) in direct) assertAnswer(generated.value(input), answer) { "$what on ${input.facts}" }
            val condition =
                try {
                    RevoktCel.compileDistrustCondition(generated.text)
                } catch (_: IllegalArgumentException) {
                    null
                }
            // Refused exactly when nothing, or everything, is distrusted once EC_UNNAMED takes any EC name's answer.
            val curveAt =
                inputs.filter { it.key in curves && direct.getValue(it) }.map { it.facts - "cert.key" }.toSet()
            val effective =
                inputs.map { if (it.key == "EC_UNNAMED") it.facts - "cert.key" in curveAt else direct.getValue(it) }
            assertEquals(true in effective && false in effective, condition != null, what)
            if (condition != null) {
                val json = condition.toJson()
                val table = Table(json)
                for ((input, answer) in direct) assertAnswer(answer, table.answer(input)) { "$what on ${input.facts}" }
                // Equal answers, equal table: the first expression with these answers wrote the same.
                val written = json.substring(json.lastIndexOf("\"axes\":"))
                assertEquals(tables.getOrPut(direct.values.toList()) { written }, written, what)
                assertEquals(condition, DistrustCondition.parse(json), what)
                compiled++
            }
        }
        assertTrue(compiled > 500, "only $compiled of 1000 expressions compiled")
        assertEquals(tables.size, tables.values.toSet().size, "other answers, another table")
        assertTrue(tables.size < compiled - 100, "${tables.size} tables of $compiled: too few expressions agree")
    }

    /** An expression of the language, with its value on an input. */
    private class Generated(
        val text: String,
        val value: (Input) -> Boolean,
    )

    private class Generator(
        private val random: Random,
        private val valued: Boolean = false,
        private val hosted: Boolean = false,
    ) {
        fun bool(depth: Int): Generated {
            if (depth == 0 || random.nextInt(11) < 5) {
                return if (hosted) {
                    hosted()
                } else if (valued) {
                    valued()
                } else {
                    leaf()
                }
            }
            val a = bool(depth - 1)
            val b = bool(depth - 1)
            return when (random.nextInt(6)) {
                0 -> {
                    Generated("!(${a.text})") { !a.value(it) }
                }

                1 -> {
                    Generated("(${a.text}) && (${b.text})") { a.value(it) && b.value(it) }
                }

                2 -> {
                    Generated("(${a.text}) || (${b.text})") { a.value(it) || b.value(it) }
                }

                3 -> {
                    Generated("(${a.text}) == (${b.text})") { a.value(it) == b.value(it) }
                }

                4 -> {
                    Generated("(${a.text}) != (${b.text})") { a.value(it) != b.value(it) }
                }

                else -> {
                    val c = bool(depth - 1)
                    Generated("((${a.text}) ? (${b.text}) : (${c.text}))") {
                        if (a.value(it)) b.value(it) else c.value(it)
                    }
                }
            }
        }

        private fun leaf(): Generated =
            when (random.nextInt(6)) {
                0 -> Generated("cert.isIssuer") { it.isIssuer }
                1 -> Generated("root.isSystem") { it.isSystem }
                2, 3 -> comparison("cert.key", KeyAlgorithm.entries.map { it.name }) { it.key }
                else -> comparison("cert.spkiSha256", HASHES) { it.hash }
            }

        /** A leaf over the facts that [RevoktCelTest.valued] gives values. */
        private fun valued(): Generated =
            when (random.nextInt(10)) {
                0 -> Generated("cert.isIssuer") { it.isIssuer }
                1 -> Generated("root.isSystem") { it.isSystem }
                2 -> comparison("cert.key", listOf("RSA", "ED448")) { it.key }
                3 -> comparison("root.spkiSha256", listOf(A)) { it.root }
                9 -> comparison("cert.spkiSha256", listOf(A)) { it.hash }
                4 -> number("leaf.lifetimeSeconds", LIVES, Long::toString) { it.lifetime }
                5, 6 -> number("leaf.notBefore", TIMES, { "timestamp(\"${Instant.ofEpochSecond(it)}\")" }) { it.from }
                else -> length()
            }

        /** A leaf over the facts that [RevoktCelTest.hosted] gives values. */
        private fun hosted(): Generated =
            when (random.nextInt(9)) {
                0 -> {
                    Generated("cert.isIssuer") { it.isIssuer }
                }

                1 -> {
                    comparison("root.spkiSha256", listOf(A)) { it.root }
                }

                2 -> {
                    comparison("cert.key", listOf("RSA")) { it.key }
                }

                3, 4, 5 -> {
                    comparison("host.dns", NAMES) { it.host }
                }

                else -> {
                    val suffix = SUFFIXES.random(random)
                    Generated("dnsWithin(host.dns, \"$suffix\")") { it.host == suffix || it.host.endsWith(".$suffix") }
                }
            }

        /** A comparison of the RSA length, guarded but for one in eight. */
        private fun length(): Generated {
            val bits = number("cert.rsaBits", BITS, Long::toString) { it.bits }
            if (random.nextInt(8) == 0) return bits
            return Generated("(cert.key == \"RSA\" && ${bits.text})") { it.key == "RSA" && bits.value(it) }
        }

        private fun number(
            fact: String,
            literals: List<Long>,
            write: (Long) -> String,
            value: (Input) -> Long,
        ): Generated {
            val n = literals.random(random)
            val text = write(n)
            return when (random.nextInt(9)) {
                0 -> Generated("$fact < $text") { value(it) < n }
                1 -> Generated("$fact <= $text") { value(it) <= n }
                2 -> Generated("$fact > $text") { value(it) > n }
                3 -> Generated("$fact >= $text") { value(it) >= n }
                4 -> Generated("$text < $fact") { n < value(it) }
                5 -> Generated("$text >= $fact") { n >= value(it) }
                6 -> Generated("$fact == $text") { value(it) == n }
                7 -> Generated("$text != $fact") { value(it) != n }
                else -> Generated("$fact in ${literals.map(write)}") { value(it) in literals }
            }
        }

        private fun comparison(
            fact: String,
            literals: List<String>,
            value: (Input) -> String?,
        ): Generated {
            val literal = literals.random(random)
            return when (random.nextInt(4)) {
                0 -> {
                    Generated("$fact == \"$literal\"") { value(it) == literal }
                }

                1 -> {
                    Generated("\"$literal\" == $fact") { value(it) == literal }
                }

                2 -> {
                    Generated("$fact != \"$literal\"") { value(it) != literal }
                }

                else -> {
                    val names = literals.shuffled(random).take(random.nextInt(1, 6))
                    Generated("$fact in ${names.joinToString(", ", "[", "]") { "\"$it\"" }}") { value(it) in names }
                }
            }
        }
    }

    private companion object {
        val A = "0a".repeat(32)
        val B = "b1".repeat(32)
        val C = "2c".repeat(32)
        val HASHES = listOf(B, A, C)
        val HASH_PAIRS = listOf(A to A, A to null, null to A, null to null)
        val BITS = listOf(2_048L, 3_072L)
        val TIMES = listOf(1_798_761_600L, 1_830_297_600L)
        val LIVES = listOf(17_280_000L)
        val SUFFIXES = listOf("example", "corp.example", "a.corp.example", "evilcorp.example")
        val NAMES = listOf("corp.example", "a.corp.example", "evilcorp.example", "c.example")
    }
}
