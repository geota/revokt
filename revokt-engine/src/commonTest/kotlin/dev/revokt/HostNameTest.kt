// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.policy.Answer
import dev.revokt.engine.policy.HostName
import dev.revokt.engine.policy.KeyFacts
import dev.revokt.engine.policy.LeafFacts
import dev.revokt.engine.policy.RootFacts
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Spec §4.1 "The host": what a condition takes host' for, and that an exemption takes it for the same. */
@OptIn(RevoktTestingApi::class)
class HostNameTest {
    private val label = "a".repeat(63)
    private val longest = "$label.$label.$label.${"b".repeat(61)}"

    private val names =
        listOf(
            "api.example.com",
            "localhost",
            "a",
            "_dmarc.a_b.example",
            "-a.b-.example",
            "xn--bcher-kva.example",
            "1.2.3.4.example",
            "1.2.3.4a",
            "0xg",
            "1x2",
            "0x7f.example",
            "3com",
            longest,
        )

    private val addresses =
        listOf(
            "127.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "::",
            "::1",
            "1::",
            "[::1]",
            "0:0:0:0:0:0:0:1",
            "2001:db8::8:800:200c:417a",
            "2001:0db8:0000:0000:0008:0800:200c:417a",
            "1:2:3:4:5:6:7::",
            "::2:3:4:5:6:7:8",
            "::ffff:192.0.2.1",
            "1:2:3:4:5:6:192.0.2.1",
            "fe80::1%en0",
            "[fe80::1%25en0]",
        )

    private val neither =
        listOf(
            null,
            "",
            ".",
            "api.example.com:443",
            "api.example.com.",
            ".example.com",
            "a..example",
            "API.example.com",
            "*.example.com",
            "a b.example",
            "b\u00fccher.example",
            "\u212a.example",
            "a.example\u0000",
            "a/b",
            "a@b.example",
            "${label}a.example",
            longest + "b",
            // The last label is a number: an address in a form that resolvers read and this parser does not.
            "1.2.3",
            "1",
            "2130706433",
            "0x7f000001",
            "0x7f.0x1",
            "a.example.1",
            "a.0x1f",
            "a.0x",
            "1.2.3.4.5",
            "01.2.3.4",
            "1.2.3.256",
            "1.2.3.04",
            // No IPv6 address.
            ":",
            ":::",
            "1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:8:9",
            "1:2:3:4:5:6:7:8::",
            "::1::",
            "1::2::3",
            "12345::",
            "g::",
            "::1:",
            ":1::",
            "::1.2.3",
            "::1.2.3.4:5",
            "1:2:3:4:5:6:7:1.2.3.4",
            "::01.2.3.4",
            "[::1",
            "::1]",
            "[]",
            "[[::1]]",
            "[127.0.0.1]",
            "[a.example]",
            "[::1]:443",
            "::1%",
            "fe80::1%e n",
            "fe80::1%en0%1",
            "127.0.0.1%en0",
        )

    @Test
    fun `host a DNS name is itself, an address is no name and anything else is unknown`() {
        assertEquals(253, longest.length)
        for (host in names) assertEquals(host, HostName.read(host), host)
        for (host in addresses) assertEquals("", HostName.read(host), host)
        for (host in neither) assertEquals(null, HostName.read(host), "$host")
    }

    private fun DistrustCondition.answer(host: String?): Answer =
        distrusts(KeyFacts.UNKNOWN, isIssuer = false, LeafFacts.UNKNOWN, RootFacts.UNKNOWN, normalisedHost(host))

    private val chain =
        PresentedChain
            .Builder()
            .certificates(listOf(TestCert().der))
            .build()
    private val path =
        Finding.Path
            .Builder()
            .status(PathStatus.FOUND)
            .source(ChainSource.RECONSTRUCTED)
            .build()

    private fun Exemption.matches(host: String?): Boolean =
        isExempt(
            ExemptionContext
                .Builder()
                .rule(Rule.DISTRUST_CONDITION)
                .chain(chain)
                .path(path)
                .host(host)
                .nowMillis(1_700_000_000_000)
                .build(),
        )

    /** `host.dns == [name]`, and `dnsWithin(host.dns, [name])`. */
    private fun conditions(name: String): Pair<DistrustCondition, DistrustCondition> =
        HostTables.compiled(name) { it == name } to HostTables.compiled("*.$name") { HostTables.within(it, name) }

    @Test
    fun `host a condition and an exemption match the same names`() {
        val random = Random(20_261_229)
        val labels = listOf("a", "corp", "evilcorp", "example", "com")

        fun name() = List(random.nextInt(1, 5)) { labels.random(random) }.joinToString(".")
        var both = 0
        repeat(5_000) {
            val literal = name()
            val host = name().let { if (random.nextInt(4) == 0) "${it.uppercase()}." else it }
            val (equal, within) = conditions(literal)
            val named = Exemption.hostIn(listOf(literal)).matches(host)
            val suffix = Exemption.hostSuffixIn(listOf(literal)).matches(host)
            assertEquals(if (named) Answer.ALL else Answer.NONE, equal.answer(host), "$host == $literal")
            assertEquals(if (suffix) Answer.ALL else Answer.NONE, within.answer(host), "$host within $literal")
            if (suffix && !named) both++
        }
        assertTrue(both > 100, "$both")
    }

    /** `host.dns == "corp.example"`, `dnsWithin(host.dns, "corp.example")` and the opposite of that, for [host]. */
    private fun conditionAnswers(host: String?): List<Answer> {
        val (equal, within) = conditions("corp.example")
        val outside = HostTables.compiled("*.corp.example") { !HostTables.within(it, "corp.example") }
        return listOf(equal, within, outside).map { it.answer(host) }
    }

    /** What `hostIn` and `hostSuffixIn` say of [host] when [entry] is what they list. */
    private fun exempts(
        host: String?,
        entry: String,
    ): List<Boolean> =
        listOf(Exemption.hostIn(listOf(entry)), Exemption.hostSuffixIn(listOf(entry))).map {
            it.matches(host)
        }

    @Test
    fun `host each row of the table, for a condition and for an exemption beside it`() {
        // A name: both by the name.
        assertEquals(listOf(Answer.ALL, Answer.ALL, Answer.NONE), conditionAnswers("corp.example"))
        assertEquals(listOf(true, true), exempts("corp.example", "corp.example"))
        assertEquals(listOf(Answer.NONE, Answer.ALL, Answer.NONE), conditionAnswers("a.corp.example"))
        assertEquals(listOf(false, true), exempts("a.corp.example", "corp.example"))
        assertEquals(listOf(Answer.NONE, Answer.NONE, Answer.ALL), conditionAnswers("evilcorp.example"))
        assertEquals(listOf(false, false), exempts("evilcorp.example", "corp.example"))
        // An address: no name to a condition, and to an exemption the text it lists.
        for (host in addresses) {
            assertEquals(listOf(Answer.NONE, Answer.NONE, Answer.ALL), conditionAnswers(host), host)
            assertEquals(listOf(true, true), exempts(host, host), host)
            assertEquals(listOf(false, false), exempts(host, "corp.example"), host)
        }
        // No host: any to a condition, and none to an exemption.
        for (host in listOf(null, "", ".")) {
            assertEquals(List(3) { Answer.SOME }, conditionAnswers(host), "$host")
            assertEquals(listOf(false, false), exempts(host, "corp.example"), "$host")
        }
        // Any other text: any to a condition, and to an exemption the text it lists.
        for (host in listOf(
            "corp.example:443",
            "1.2.3",
            "a b.example",
            "a..example",
            "[a.example]",
            "::1%",
            longest + "b",
        )) {
            assertEquals(List(3) { Answer.SOME }, conditionAnswers(host), host)
            assertEquals(listOf(true, true), exempts(host, host), host)
            assertEquals(listOf(false, false), exempts(host, "corp.example"), host)
        }
        for (host in listOf("a b.corp.example", "b\u00fccher.corp.example")) {
            assertEquals(List(3) { Answer.SOME }, conditionAnswers(host), host)
            assertEquals(listOf(false, true), exempts(host, "corp.example"), host)
        }
        for (host in neither - listOf("API.example.com", "api.example.com.")) {
            assertEquals(List(3) { Answer.SOME }, conditionAnswers(host), "$host")
        }
    }

    @Test
    fun `host an oversized text is unknown, whatever it would be when read`() {
        val many = "a.".repeat(100_000)
        for (host in listOf(many + "a", "0:".repeat(100_000), "[" + "::".repeat(100_000) + "]", many + "%en0")) {
            assertEquals(null, HostName.read(host))
        }
        assertEquals("", HostName.read("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"))
        assertEquals("", HostName.read("fe80::1%" + "a".repeat(1_000)))
    }
}
