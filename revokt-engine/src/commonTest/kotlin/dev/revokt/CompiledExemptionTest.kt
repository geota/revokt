// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.ExemptionTables.A
import dev.revokt.ExemptionTables.B
import dev.revokt.ExemptionTables.OTHER
import dev.revokt.ExemptionTables.Values
import dev.revokt.ExemptionTables.compiled
import dev.revokt.ExemptionTables.context
import okio.ByteString.Companion.decodeHex
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** Spec §4.3: what a compiled exemption lifts, beside the shipped helpers, what it never lifts and which texts it refuses. */
class CompiledExemptionTest {
    private val company =
        """{"exemptionFormat":1,"facts":1,""" +
            """"expression":"root.certSha256 == \"$A\" && dnsWithin(host.dns, \"corp.example\")",""" +
            """"axes":{"host.dns":[["*.corp.example"]],"root.certSha256":[["$A"]]},"exempts":"8"}"""

    private fun json(
        axes: String,
        exempts: String = "8",
        head: String = """"exemptionFormat":1,"facts":1""",
        expression: String = "x",
    ): String = """{$head,"expression":"$expression","axes":{$axes},"exempts":"$exempts"}"""

    private val host = """"host.dns":[["a.example"]]"""
    private val root = """"root.certSha256":[["$A"]]"""
    private val platform = """"path.platformOnly":[false,true]"""

    private fun assertRefused(
        text: String,
        what: String = text,
    ) {
        assertFailsWith<IllegalArgumentException>(what) { CompiledExemption.parse(text) }
    }

    @Test
    fun `exemption toJson and parse round trip`() {
        val parsed = CompiledExemption.parse(company)
        assertEquals(company, parsed.toJson())
        val built =
            compiled(
                listOf("*.corp.example"),
                listOf(A),
                "root.certSha256 == \"$A\" && dnsWithin(host.dns, \"corp.example\")",
            ) { root == A && within("corp.example") }
        assertEquals(company, built.toJson())
        assertEquals(parsed, built)
        assertTrue("dnsWithin" in parsed.toString(), parsed.toString())
        // The facts are in the order of the spec's table.
        val all =
            compiled(listOf("a.example"), listOf(A)) { host == "a.example" && root == A && platformOnly }.toJson()
        assertEquals(json("$host,$root,$platform", "40"), all)
        assertEquals(all, CompiledExemption.parse(all).toJson())
    }

    /** An atom or a combination of the four helpers, with what the compiled expression asks for the same. */
    private class Paired(
        val helper: Exemption,
        val expression: Values.() -> Boolean,
    )

    private val names = listOf("corp.example", "a.corp.example", "evilcorp.example", "b.a.corp.example", "example")

    private fun atom(random: Random): Paired {
        val name = names.random(random)
        val hash = listOf(A, B).random(random)
        return when (random.nextInt(4)) {
            0 -> Paired(Exemption.hostIn(listOf(name))) { host == name }
            1 -> Paired(Exemption.hostSuffixIn(listOf(name))) { within(name) }
            2 -> Paired(Exemption.anchorCertIn(listOf(hash.decodeHex().toByteArray()))) { root == hash }
            else -> Paired(Exemption.platformOnly()) { platformOnly }
        }
    }

    private fun paired(
        random: Random,
        depth: Int,
    ): Paired {
        if (depth == 0 || random.nextInt(4) == 0) return atom(random)
        val (a, b) = paired(random, depth - 1) to paired(random, depth - 1)
        return if (random.nextBoolean()) {
            Paired(a.helper and b.helper) { a.expression(this) && b.expression(this) }
        } else {
            Paired(a.helper or b.helper) { a.expression(this) || b.expression(this) }
        }
    }

    private val literals = names + names.map { "*.$it" }

    @Test
    fun `exemption equals the helpers for every name and placed root, and lifts no more anywhere else`() {
        val random = Random(20_261_231)
        val hosts = names + names.map { "x.$it" } + listOf("other.test", "A.Corp.Example.")
        val known =
            hosts.flatMap { h ->
                listOf(A, B, OTHER).flatMap { r ->
                    listOf(null, PathReason.PLATFORM_ONLY, PathReason.NO_CANDIDATE).map { context(h, r, reason = it) }
                }
            }
        val doubtful =
            (hosts + listOf(null, "", "192.0.2.1", "::1", "corp.example:443", "1.2.3")).flatMap { h ->
                listOf(A to false, null to true, null to false, A to true).map { (r, placed) -> context(h, r, placed) }
            }
        var compiled = 0
        repeat(2_000) { n ->
            val pair = paired(random, 3)
            val exemption =
                try {
                    compiled(literals, listOf(A, B), exempts = pair.expression)
                } catch (_: IllegalArgumentException) {
                    // It names nothing: the helper lifts the rule for a stranger too.
                    val stranger =
                        listOf(
                            null,
                            PathReason.PLATFORM_ONLY,
                        ).map { context("other.test", OTHER, reason = it) }
                    val nowhere = known.none { pair.helper.isExempt(it) }
                    assertTrue(nowhere || stranger.any { pair.helper.isExempt(it) }, "$n was refused")
                    return@repeat
                }
            compiled++
            for (c in known) {
                assertEquals(
                    pair.helper.isExempt(c),
                    exemption.isExempt(c),
                    "$n: ${exemption.toJson()} on $c",
                )
            }
            for (c in doubtful) {
                assertTrue(pair.helper.isExempt(c) || !exemption.isExempt(c), "$n: ${exemption.toJson()} on $c")
            }
        }
        assertTrue(compiled > 1_000, "$compiled compiled")
    }

    @Test
    fun `exemption an unknown host lifts nothing, with a negation too, and an address is no name`() {
        val named = compiled(listOf("a.example")) { host == "a.example" }
        val within = compiled(listOf("*.a.example")) { within("a.example") }
        val but = compiled(listOf("a.example"), listOf(A)) { root == A && host != "a.example" }
        val either = compiled(listOf("a.example"), listOf(A)) { root == A || host == "a.example" }

        fun answers(host: String?) = listOf(named, within, but, either).map { it.isExempt(context(host, A)) }
        assertEquals(listOf(true, true, false, true), answers("a.example"))
        assertEquals(listOf(false, true, true, true), answers("b.a.example"))
        for (address in listOf("192.0.2.1", "2001:db8::1", "[::1]", "fe80::1%en0")) {
            assertEquals(listOf(false, false, true, true), answers(address), address)
        }
        for (host in listOf(null, "", "a.example:443", "a.example..", "1.2.3", "b\u00fccher.a.example")) {
            assertEquals(listOf(false, false, false, true), answers(host), "$host")
        }
        // The shipped helper compares the text as it was listed.
        assertTrue(Exemption.hostIn(listOf("a.example:443")).isExempt(context("a.example:443")))
        assertTrue(Exemption.hostSuffixIn(listOf("example:443")).isExempt(context("a.example:443")))
        assertTrue(Exemption.hostIn(listOf("192.0.2.1")).isExempt(context("192.0.2.1")))
    }

    @Test
    fun `exemption a root that is missing or not known to be one lifts nothing, with a negation too`() {
        val rooted = compiled(roots = listOf(A)) { root == A }
        val but = compiled(listOf("a.example"), listOf(A)) { host == "a.example" && root != A }
        val either = compiled(listOf("a.example"), listOf(A)) { root == A || host == "a.example" }

        fun answers(
            root: String?,
            placed: Boolean,
            host: String = "a.example",
        ) = listOf(rooted, but, either).map { it.isExempt(context(host, root, placed)) }
        assertEquals(listOf(true, false, true), answers(A, placed = true))
        assertEquals(listOf(false, true, true), answers(OTHER, placed = true))
        for ((root, placed) in listOf(A to false, OTHER to false, null to true, null to false)) {
            assertEquals(listOf(false, false, true), answers(root, placed), "$root $placed")
            assertEquals(listOf(false, false, false), answers(root, placed, "b.example"), "$root $placed")
        }
        assertTrue(
            Exemption.anchorCertIn(listOf(A.decodeHex().toByteArray())).isExempt(context(root = A, placed = false)),
        )
    }

    @Test
    fun `exemption whether the root is one is asked only where the table needs it, and is unknown by default`() {
        var asked = 0

        fun counted(root: String?) =
            context("a.example", root)
                .newBuilder()
                .rootPlaced {
                    asked++
                    true
                }.build()
        assertTrue(compiled(listOf("a.example")) { host == "a.example" }.isExempt(counted(A)))
        assertFalse(compiled(roots = listOf(A)) { root == A }.isExempt(counted(null)))
        assertEquals(0, asked)
        assertTrue(compiled(roots = listOf(A)) { root == A }.isExempt(counted(A)))
        assertEquals(1, asked)
        // A context keeps it when it is built again, and one that was not told does not know.
        val told = context("a.example", A)
        assertTrue(compiled(roots = listOf(A)) { root == A }.isExempt(told.newBuilder().build()))
        val untold =
            ExemptionContext
                .Builder()
                .rule(told.rule)
                .chain(told.chain)
                .path(told.path)
                .nowMillis(told.nowMillis)
                .build()
        assertFalse(compiled(roots = listOf(A)) { root == A }.isExempt(untold))
    }

    @Test
    fun `exemption platformOnly is the path's reason and nothing else`() {
        val exemption = compiled(listOf("a.example")) { platformOnly && host == "a.example" }
        for (reason in PathReason.entries.filter { it.status == PathStatus.NO_ISSUER } + null) {
            val expected = reason == PathReason.PLATFORM_ONLY
            assertEquals(expected, exemption.isExempt(context("a.example", reason = reason)), "$reason")
            assertFalse(exemption.isExempt(context("b.example", reason = reason)), "$reason")
        }
    }

    @Test
    fun `exemption that names no host and no root is refused, however it is written`() {
        val hosts = listOf("a.example", "*.corp.example", "*.com")
        val refused =
            mapOf<String, Values.() -> Boolean>(
                "true" to { true },
                "path.platformOnly" to { platformOnly },
                "!path.platformOnly" to { !platformOnly },
                "another host" to { host != "a.example" },
                "outside a suffix" to { !within("corp.example") },
                "another root" to { root != A },
                "another host and another root" to { host != "a.example" && root != A },
                "another root, by the platform alone" to { platformOnly && root != A },
                "a host, or any by the platform alone" to { host == "a.example" || platformOnly },
                "a root, or another host" to { root == A || host != "a.example" },
                "a choice with one side open" to { if (host == "a.example") root == A else platformOnly },
                "a contradiction beside a tautology" to {
                    (root == A && root != A) || host != "a.example" || root == A
                },
            )
        for ((what, exempts) in refused) {
            val e = assertFailsWith<IllegalArgumentException>(what) { compiled(hosts, listOf(A), exempts = exempts) }
            assertTrue("names no host and no root" in e.message.orEmpty(), "$what: ${e.message}")
        }
        for ((what, exempts) in mapOf<String, Values.() -> Boolean>(
            "false" to { false },
            "a contradiction" to { host == "a.example" && host == "b.example" },
        )) {
            val e = assertFailsWith<IllegalArgumentException>(what) { compiled(hosts, listOf(A), exempts = exempts) }
            assertTrue("lifts nothing" in e.message.orEmpty(), "$what: ${e.message}")
        }
        // The same in a text, whose table has no other fault.
        for ((axes, exempts) in listOf(
            "" to "8",
            "" to "0",
            platform to "4",
            platform to "8",
            host to "4",
            root to "4",
            "$host,$root" to "1",
            "$host,$root" to "7",
            "$host,$platform" to "7",
            "$host,$platform" to "d",
            "$host,$root,$platform" to "01",
            "$host,$root,$platform" to "82",
        )) {
            assertRefused(json(axes, exempts))
        }
        // What names something is the author's to judge, a wide suffix too.
        compiled(hosts, listOf(A)) { within("com") }
        compiled(hosts, listOf(A)) { root == A || within("com") }
        compiled(hosts, listOf(A)) { host == "a.example" && root != A }
        compiled(hosts, listOf(A)) { root == A && host != "a.example" }
        CompiledExemption.parse(json("$host,$root", "e"))
    }

    @Test
    fun `exemption a condition's text is no exemption and an exemption's no condition`() {
        val hosts = """"axes":{$host}"""
        val condition = """{"conditionFormat":1,"facts":1,"expression":"x",$hosts,"distrusts":"8"}"""
        assertEquals(condition, DistrustCondition.parse(condition).toJson())
        assertRefused(condition)
        val exemption = json(host)
        assertEquals(exemption, CompiledExemption.parse(exemption).toJson())
        assertFailsWith<IllegalArgumentException> { DistrustCondition.parse(exemption) }
        // Nor with one member of the other's.
        assertRefused(condition.replace("conditionFormat", "exemptionFormat"))
        assertRefused(condition.replace("distrusts", "exempts"))
        assertRefused(exemption.dropLast(1) + ""","distrusts":"8"}""")
        for ((from, to) in listOf("exemptionFormat" to "conditionFormat", "exempts" to "distrusts")) {
            assertFailsWith<IllegalArgumentException> { DistrustCondition.parse(exemption.replace(from, to)) }
        }
        // Nor with the other's facts.
        for (axis in listOf(
            """"cert.key":[["RSA"]]""",
            """"cert.isIssuer":[false,true]""",
            """"root.isSystem":[false,true]""",
            """"cert.spkiSha256":[["$A"]]""",
            """"root.spkiSha256":[["$A"]]""",
            """"leaf.notBefore":[1]""",
            """"leaf.lifetimeSeconds":[1]""",
        )) {
            DistrustCondition.parse(
                """{"conditionFormat":1,"facts":1,"expression":"x","axes":{$axis},"distrusts":"8"}""",
            )
            assertRefused(json(axis))
        }
        for (axis in listOf(root, platform)) {
            assertFailsWith<IllegalArgumentException>(axis) {
                DistrustCondition.parse(
                    """{"conditionFormat":1,"facts":1,"expression":"x","axes":{$axis},"distrusts":"8"}""",
                )
            }
        }
    }

    @Test
    fun `exemption takes 16384 combinations, and more are refused before one is evaluated`() {
        val hosts = List(127) { "h$it.example" }
        val roots = List(63) { it.toString(16).padStart(64, '0') }
        // With the group of the rest 128 * 64, twice for path.platformOnly. Each host has roots of its own.
        val most =
            compiled(hosts, roots) {
                val (h, r) = hosts.indexOf(host) + 1 to roots.indexOf(root) + 1
                h > 0 && r > 0 &&
                    (if (r <= 7) h shr (r - 1) and 1 == 1 else (h + r) % 63 == 0 || (platformOnly && r == 8))
            }
        assertEquals(most, CompiledExemption.parse(most.toJson()))
        assertTrue(most.isExempt(context("h0.example", roots[0])))
        assertFalse(most.isExempt(context("h1.example", roots[0])))
        for ((h, r) in listOf(hosts + "x.example" to roots, hosts to roots + OTHER)) {
            val e = assertFailsWith<IllegalArgumentException> { compiled(h, r) { error("evaluated") } }
            assertTrue("over 16384" in e.message.orEmpty(), e.message)
        }
        // parse counts before it reads the answers, which are missing here.
        val names = (hosts + "x.example").sorted().joinToString(",") { "[\"$it\"]" }
        val hashes = roots.joinToString(",") { "[\"$it\"]" }
        val over = """"host.dns":[$names],"root.certSha256":[$hashes],$platform"""
        val e = assertFailsWith<IllegalArgumentException> { CompiledExemption.parse(json(over, "0")) }
        assertTrue("over 16384" in e.message.orEmpty(), e.message)
    }

    @Test
    fun `exemption parse refuses a text that was cut, and any that toJson does not write`() {
        for (end in company.indices) assertRefused(company.take(end))
        for (start in 1 until company.length) assertRefused(company.drop(start))
        for (i in 0..company.length) {
            // In the expression a space is another expression, which is not looked at.
            val text = company.take(i) + " " + company.drop(i)
            val inExpression = company.take(i).let { "\"expression\":\"" in it && "\",\"axes\"" !in it }
            if (!inExpression) assertRefused(text)
        }
        val bad =
            mapOf(
                "a line end" to company + "\n",
                "a second one" to company + company,
                "members in another order" to """{"facts":1,"exemptionFormat":1${company.substring(30)}""",
                "facts in another order" to json("$root,$host"),
                "another format" to json(host, head = """"exemptionFormat":2,"facts":1"""),
                "a format as text" to json(host, head = """"exemptionFormat":"1","facts":1"""),
                "newer facts" to json(host, head = """"exemptionFormat":1,"facts":2"""),
                "a repeated member" to json(host, head = """"exemptionFormat":1,"facts":1,"facts":1"""),
                "an escape that is not needed" to json(host, expression = "\\u0078"),
                "a character that is not ASCII" to json(host, expression = "\u00e9"),
                "an unused bit" to json(host, "9"),
                "a digit too many" to json(host, "80"),
                "a digit too few" to json("$host,$root,$platform", "8"),
                "upper case" to json("$host,$root", "E"),
                "a host twice" to json(""""host.dns":[["a.example","a.example"]]"""),
                "a host that is no name" to json(""""host.dns":[["a.example:443"]]"""),
                "a suffix over 250 characters" to json(""""host.dns":[["*.${HostTables.name(251)}"]]"""),
                "a hash in upper case" to json(""""root.certSha256":[["${A.uppercase()}"]]"""),
                "a short hash" to json(""""root.certSha256":[["${A.drop(1)}"]]"""),
                "a fact that changes nothing" to json("$host,$platform", "c"),
                "a bool the other way round" to json("""$host,"path.platformOnly":[true,false]""", "4"),
            )
        for ((what, text) in bad) assertRefused(text, what)
        for (good in listOf(
            json(host),
            json("$host,$root"),
            json("$host,$platform", "4"),
        )) {
            CompiledExemption.parse(good)
        }
        // Over 16 KiB.
        assertRefused(json(host, expression = "a".repeat(16_384)))
        val control = "\u0001".repeat(4_000)
        assertFailsWith<IllegalArgumentException> { compiled(listOf("a.example"), expression = control) { host != "" } }
    }

    @Test
    fun `exemption equality is by table and not by expression`() {
        val a = CompiledExemption.parse(json(host, expression = "a"))
        val b = CompiledExemption.parse(json(host, expression = "b"))
        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
        assertNotEquals(a, CompiledExemption.parse(json(root)))
        assertNotEquals(a, CompiledExemption.parse(json("$host,$platform", "4")))
        assertFalse(a.equals(Exemption.hostIn(listOf("a.example"))))
        // A condition with the same axes and answers is no exemption.
        val condition = HostTables.compiled("a.example") { it == "a.example" }
        assertFalse(a.equals(condition) || condition.equals(a))
    }
}
