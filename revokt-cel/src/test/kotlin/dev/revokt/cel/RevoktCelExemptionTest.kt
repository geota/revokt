// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.cel

import dev.cel.common.CelFunctionDecl
import dev.cel.common.CelOverloadDecl
import dev.cel.common.types.SimpleType
import dev.cel.compiler.CelCompiler
import dev.cel.compiler.CelCompilerFactory
import dev.cel.runtime.CelFunctionBinding
import dev.cel.runtime.CelRuntime
import dev.cel.runtime.CelRuntimeFactory
import dev.revokt.ChainSource
import dev.revokt.CompiledExemption
import dev.revokt.ExemptionContext
import dev.revokt.Finding
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.PresentedChain
import dev.revokt.RevoktInternalApi
import dev.revokt.Rule
import java.util.HexFormat
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Spec §4.3 "The language": what [RevoktCel.compileExemption] accepts, refuses and writes. */
class RevoktCelExemptionTest {
    private fun assertCompiled(
        expression: String,
        tail: String,
    ) {
        val json = RevoktCel.compileExemption(expression).toJson()
        assertTrue(json.startsWith("""{"exemptionFormat":1,"facts":1,"expression":"""), json)
        assertTrue(json.endsWith(""""axes":{$tail"}"""), "$expression: $json")
        assertEquals(json, CompiledExemption.parse(json).toJson())
    }

    private fun refusal(expression: String): String =
        assertFailsWith<IllegalArgumentException>(expression.take(80)) {
            RevoktCel.compileExemption(expression)
        }.message.orEmpty()

    @Test
    fun `cel exemption compiles what the helpers ask`() {
        val host = """"host.dns":[["*.corp.example"]]"""
        val root = """"root.certSha256":[["$A"]]"""
        val platform = """"path.platformOnly":[false,true]"""
        for ((expression, tail) in mapOf(
            "root.certSha256 == '$A' && dnsWithin(host.dns, 'corp.example')" to """$host,$root},"exempts":"8""",
            "path.platformOnly && dnsWithin(host.dns, 'corp.example')" to """$host,$platform},"exempts":"4""",
            "host.dns in ['b.example', 'a.example']" to
                """"host.dns":[["a.example","b.example"]]},"exempts":"8""",
            "'$A' == root.certSha256" to """$root},"exempts":"8""",
            "root.certSha256 in ['$B', '$A']" to """"root.certSha256":[["$A","$B"]]},"exempts":"8""",
            "dnsWithin(host.dns, 'corp.example') ? root.certSha256 == '$A' : false" to
                """$host,$root},"exempts":"8""",
            "!(root.certSha256 != '$A') && (path.platformOnly || !path.platformOnly)" to """$root},"exempts":"8""",
        )) {
            assertCompiled(expression, tail)
        }
        val expression = "root.certSha256 == '$A' // the company's"
        val written = RevoktCel.compileExemption(expression)
        assertTrue(expression in written.toString(), written.toString())
        assertEquals(RevoktCel.compileExemption("root.certSha256 == '$A'"), written)
    }

    @Test
    fun `cel exemption that names no host and no root is refused, however it is written`() {
        for (expression in listOf(
            "true",
            "path.platformOnly",
            "!path.platformOnly",
            "host.dns != 'a.example'",
            "!(host.dns in ['a.example', 'b.example'])",
            "!dnsWithin(host.dns, 'corp.example')",
            "root.certSha256 != '$A'",
            "path.platformOnly || host.dns == 'a.example'",
            "root.certSha256 == '$A' || host.dns != 'a.example'",
            "path.platformOnly ? true : host.dns == 'a.example'",
            "host.dns == 'a.example' ? root.certSha256 == '$A' : path.platformOnly",
            "(host.dns == 'a.example') == (root.certSha256 == '$A')",
            "!(host.dns == 'a.example' && root.certSha256 == '$A')",
            "host.dns == 'a.example' || host.dns != 'a.example'",
        )) {
            assertTrue("names no host and no root" in refusal(expression), "$expression: ${refusal(expression)}")
        }
        for (expression in listOf("false", "host.dns == 'a.example' && host.dns == 'b.example'")) {
            assertTrue("lifts nothing" in refusal(expression), "$expression: ${refusal(expression)}")
        }
        // The author's to judge (spec §4.3).
        for (expression in listOf(
            "dnsWithin(host.dns, 'com')",
            "host.dns == 'a.example'",
            "root.certSha256 == '$A' || dnsWithin(host.dns, 'corp.example')",
            "host.dns == 'a.example' && root.certSha256 != '$A'",
        )) {
            RevoktCel.compileExemption(expression)
        }
    }

    @Test
    fun `cel exemption knows its own facts alone, and a condition none of them`() {
        val named = "root.certSha256 == '$A' &&"
        for (used in listOf(
            "cert.isIssuer",
            "root.isSystem",
            "cert.key == 'RSA'",
            "cert.spkiSha256 == '$A'",
            "root.spkiSha256 == '$A'",
            "cert.rsaBits < 2048",
            "leaf.lifetimeSeconds < 60",
            "leaf.notBefore < timestamp('2027-01-01T00:00:00Z')",
        )) {
            RevoktCel.compileDistrustCondition(if ("rsaBits" in used) "cert.key == 'RSA' && $used" else used)
            val message = refusal("$named $used")
            assertTrue("a condition" !in message, "$used: $message")
        }
        assertTrue("an exemption cannot use cert.isIssuer" in refusal("$named cert.isIssuer"))
        for (fact in listOf("root.certSha256 == '$A'", "path.platformOnly")) {
            val e =
                assertFailsWith<IllegalArgumentException>(
                    fact,
                ) { RevoktCel.compileDistrustCondition("cert.isIssuer && $fact") }
            assertTrue("a condition cannot use" in e.message.orEmpty(), e.message)
        }
    }

    @Test
    fun `cel exemption refuses an expression outside the language`() {
        val named = "host.dns == 'a.example' &&"
        for (expression in listOf(
            "",
            "$named",
            "host.dns",
            "path.platformonly && host.dns == 'a.example'",
            "$named path.platformOnly == 'true'",
            "$named path.reason == 'PLATFORM_ONLY'",
            "host.dns < 'a.example'",
            "$named root.certSha256 >= '$A'",
            "$named 1 == 1",
            "$named 1 < 2",
            "$named timestamp('2027-01-01T00:00:00Z') == timestamp('2027-01-01T00:00:00Z')",
            "root.certSha256 == host.dns",
            "root.certSha256 == '${A.uppercase()}'",
            "root.certSha256 == '${A.drop(1)}'",
            "root.certSha256 == ''",
            "root.certSha256 in ['$A', 'x']",
            "root.certSha256.startsWith('0a')",
            "dnsWithin(root.certSha256, 'a.example')",
            "dnsWithin(host.dns, '192.0.2.1')",
            "host.dns == '192.0.2.1'",
            "host.dns == '*.example'",
            "host.dns == 'a.example:443'",
            "host.dns == 'A.example'",
            "[path.platformOnly, 'x'] == [true, 'x'] && host.dns == 'a.example'",
            "$named [\"a\"].exists(x, x == 'a')",
            "$named rule == 'NO_SCTS'",
            "!".repeat(249) + "(host.dns == 'a.example')",
            "host.dns == 'a.example' //" + "a".repeat(4_096),
            "host.dns == 'a.example' //" + "\u0001".repeat(3_000),
        )) {
            assertTrue("a condition" !in refusal(expression), "${expression.take(80)}: ${refusal(expression)}")
        }
        val order = refusal("host.dns < 'a.example'")
        assertTrue("<" in order && "rsaBits" !in order && "leaf." !in order, order)
    }

    @Test
    fun `cel exemption counts the combinations of the facts it uses, and refuses more than 16384`() {
        val roots = (1..40).joinToString(",") { "'${it.toString().padStart(64, '0')}'" }

        // 41 roots, twice for the bool: 199 hosts are 16,318 combinations, and 200 are 16,400.
        fun expression(hosts: Int): String {
            val names = ('a'..'z').flatMap { a -> ('a'..'z').map { b -> "'$a$b'" } }.take(hosts)
            return "path.platformOnly && root.certSha256 in [$roots] && host.dns in [${names.joinToString(",")}]"
        }
        RevoktCel.compileExemption(expression(198))
        assertTrue("over 16384" in refusal(expression(199)), refusal(expression(199)))
    }

    @Test
    fun `cel comment ends at a line feed only`() {
        val one = RevoktCel.compileExemption("host.dns == 'a.example'")
        val rest = "|| host.dns == 'b.example'"
        for (end in listOf("\r", "\u2028", "\u0085")) {
            assertEquals(one, RevoktCel.compileExemption("host.dns == 'a.example' // x$end$rest"))
        }
        val both = RevoktCel.compileExemption("host.dns in ['a.example', 'b.example']")
        assertEquals(both, RevoktCel.compileExemption("host.dns == 'a.example' // x\n$rest"))
    }

    private class Input(
        val host: String,
        val root: String,
        val platformOnly: Boolean,
    ) {
        val facts =
            mapOf("host.dns" to host, "root.certSha256" to root, "path.platformOnly" to platformOnly)

        val context: ExemptionContext =
            ExemptionContext
                .Builder()
                .rule(Rule.NO_SCTS)
                .chain(CHAIN)
                .path(
                    Finding.Path
                        .Builder()
                        .status(if (platformOnly) PathStatus.NO_ISSUER else PathStatus.FOUND)
                        .source(ChainSource.RECONSTRUCTED)
                        .reason(PathReason.PLATFORM_ONLY.takeIf { platformOnly })
                        .anchorCertSha256(HexFormat.of().parseHex(root))
                        .build(),
                ).host(host)
                .nowMillis(0)
                .rootPlaced { true }
                .build()
    }

    /** Each host named, one below it and one that only ends alike, under each root and reason. */
    private val inputs =
        NAMES.flatMap { listOf(it, "x.$it", "evil$it") }.plus("other.test").distinct().flatMap { host ->
            listOf(A, B, OTHER).flatMap { root -> listOf(false, true).map { Input(host, root, it) } }
        }

    private fun bool(
        random: Random,
        depth: Int,
    ): String {
        if (depth == 0 || random.nextInt(4) == 0) {
            val name = NAMES.random(random)
            return when (random.nextInt(7)) {
                0 -> "path.platformOnly"
                1 -> "root.certSha256 == '$A'"
                2 -> "root.certSha256 != '$B'"
                3 -> "root.certSha256 in ['$A', '$B']"
                4 -> "host.dns == '$name'"
                else -> "dnsWithin(host.dns, '$name')"
            }
        }
        val (a, b) = bool(random, depth - 1) to bool(random, depth - 1)
        return when (random.nextInt(6)) {
            0 -> "!($a)"
            1, 2 -> "($a) && ($b)"
            3 -> "($a) || ($b)"
            4 -> "($a) == ($b)"
            else -> "(($a) ? ($b) : (${bool(random, depth - 1)}))"
        }
    }

    @Test
    fun `cel exemption answers as direct evaluation does for generated expressions`() {
        val tables = HashMap<List<Boolean>, CompiledExemption>()
        var compiled = 0
        for (seed in 0 until 1_500) {
            val expression = bool(Random(seed), 4)
            val program = RUNTIME.createProgram(COMPILER.compile(expression).ast)
            val direct = inputs.associateWith { program.eval(it.facts) as Boolean }
            val exemption =
                try {
                    RevoktCel.compileExemption(expression)
                } catch (_: IllegalArgumentException) {
                    null
                }
            val stranger = direct.any { (input, lifts) -> lifts && input.host == "other.test" && input.root == OTHER }
            assertEquals(!stranger && true in direct.values, exemption != null, expression)
            if (exemption == null) continue
            for ((input, lifts) in direct) {
                assertAnswer(lifts, exemption.isExempt(input.context)) { "$expression on ${input.facts}" }
            }
            assertEquals(tables.getOrPut(direct.values.toList()) { exemption }, exemption, expression)
            compiled++
        }
        assertTrue(compiled > 300, "$compiled compiled")
    }

    private companion object {
        val A = "0a".repeat(32)
        val B = "b1".repeat(32)
        val OTHER = "ff".repeat(32)
        val NAMES = listOf("example", "corp.example", "a.corp.example", "evilcorp.example")
        val CHAIN: PresentedChain = PresentedChain.Builder().certificates(listOf(byteArrayOf(0x30, 0))).build()

        /** cel-java itself, with a `dnsWithin` in other words than [RevoktCel]'s. */
        val COMPILER: CelCompiler =
            CelCompilerFactory
                .standardCelCompilerBuilder()
                .addVar("host.dns", SimpleType.STRING)
                .addVar("root.certSha256", SimpleType.STRING)
                .addVar("path.platformOnly", SimpleType.BOOL)
                .addFunctionDeclarations(
                    CelFunctionDecl.newFunctionDeclaration(
                        "dnsWithin",
                        CelOverloadDecl.newGlobalOverload(
                            "within",
                            SimpleType.BOOL,
                            SimpleType.STRING,
                            SimpleType.STRING,
                        ),
                    ),
                ).build()
        val RUNTIME: CelRuntime =
            CelRuntimeFactory
                .plannerRuntimeBuilder()
                .addFunctionBindings(
                    CelFunctionBinding.fromOverloads(
                        "dnsWithin",
                        CelFunctionBinding.from("within", String::class.java, String::class.java) { host, suffix ->
                            ".$host".endsWith(".$suffix")
                        },
                    ),
                ).build()
    }
}
