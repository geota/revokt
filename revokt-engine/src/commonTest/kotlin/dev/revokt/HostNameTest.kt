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

    private fun Exemption.matches(host: String): Boolean =
        isExempt(
            ExemptionContext
                .Builder()
                .rule(Rule.POLICY)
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

    @Test
    fun `host an address is no name to a condition, and one that cannot be read is any`() {
        val (equal, within) = conditions("corp.example")
        val outside = HostTables.compiled("*.corp.example") { !HostTables.within(it, "corp.example") }
        for (host in addresses) {
            assertEquals(
                listOf(Answer.NONE, Answer.NONE, Answer.ALL),
                listOf(equal, within, outside).map { it.answer(host) },
                host,
            )
        }
        // An entry an exemption would match, were the host a name.
        for (host in neither -
            listOf(
                "API.example.com",
                "api.example.com.",
            ) + "corp.example:443" + "a b.corp.example") {
            assertEquals(List(3) { Answer.SOME }, listOf(equal, within, outside).map { it.answer(host) }, "$host")
        }
    }
}
