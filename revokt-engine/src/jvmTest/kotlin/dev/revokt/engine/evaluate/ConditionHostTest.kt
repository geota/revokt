// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.BOOLS
import dev.revokt.DistrustCondition
import dev.revokt.KeyAlgorithm
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.FixtureCert
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** Spec §4.1 "The host", on paths. Each host here is host'. */
class ConditionHostTest {
    private val cw = ConditionWorld()
    private val a = cw.root("A")
    private val b = cw.root("B")
    private val i = cw.ca("I", a)
    private val iB = cw.cross(i, b)
    private val leaf = cw.leaf(i)

    private fun condition(
        name: String,
        vararg hosts: String,
        root: FixtureCert? = null,
        matches: (host: String, root: Boolean) -> Boolean,
    ): DistrustCondition {
        val key = root?.keyHash?.hex()
        val literals = BOOLS + mapOf("host.dns" to hosts.toSet(), "root.spkiSha256" to setOfNotNull(key))
        return DistrustCondition.compiled(name, literals) {
            it["cert.isIssuer"] == false && matches(it.getValue("host.dns") as String, it["root.spkiSha256"] == key)
        }
    }

    /** `!cert.isIssuer && host.dns == "api.corp.example"`. */
    private val api = condition("api", "api.corp.example") { host, _ -> host == "api.corp.example" }

    /** `!cert.isIssuer && dnsWithin(host.dns, "corp.example")`. */
    private val corp =
        condition("corp", "*.corp.example") { host, _ ->
            host == "corp.example" ||
                host.endsWith(".corp.example")
        }

    /** `!cert.isIssuer && !dnsWithin(host.dns, "corp.example")`. */
    private val outside =
        condition("outside", "*.corp.example") { host, _ -> host != "corp.example" && !host.endsWith(".corp.example") }

    /** `!cert.isIssuer && host.dns == "api.corp.example" && root.spkiSha256 != B's`. */
    private val pinned =
        condition("pinned", "api.corp.example", root = b) { host, isB -> host == "api.corp.example" && !isB }

    private fun run(
        condition: DistrustCondition?,
        host: String?,
        vararg presented: FixtureCert = arrayOf(leaf, i),
    ): Run = cw.run(presented.toList(), listOf(a, b), RevoktPolicy.DEFAULT.distrusting(condition), host = host)

    /** What the leaf's finding says of an unknown value; null for a chain accepted with no finding. */
    private fun rested(v: Verdict): Boolean? {
        if (v is Verdict.Accepted) {
            assertEquals(emptySet(), v.firedRules)
            assertEquals(emptyList(), distrusted(v))
            return null
        }
        assertEquals(setOf(Rule.DISTRUST_CONDITION), v.firedRules)
        val hit = distrusted(v).single()
        assertEquals(
            distrusted(leaf, isIssuer = false, key = KeyAlgorithm.ED25519, restedOnUnknown = hit.restedOnUnknown),
            hit,
        )
        return hit.restedOnUnknown
    }

    @Test
    fun `a condition holds for its host or suffix, an address is no name, and an unknown host is any`() {
        val known = false
        for ((host, expected) in listOf(
            "api.corp.example" to listOf(known, known, null),
            "corp.example" to listOf(null, known, null),
            "x.api.corp.example" to listOf(null, known, null),
            "evilcorp.example" to listOf(null, null, known),
            "corp.example.test" to listOf(null, null, known),
            "192.0.2.1" to listOf(null, null, known),
            "2001:db8::1" to listOf(null, null, known),
            "api.corp.example:443" to listOf(true, true, true),
            "1.2.3" to listOf(true, true, true),
            "b\u00fccher.corp.example" to listOf(true, true, true),
            null to listOf(true, true, true),
        )) {
            val answers = listOf(api, corp, outside).map { rested(run(it, host).evaluate().verdict) }
            assertEquals(expected, answers, "$host")
        }
    }

    @Test
    fun `another root lifts the leaf for the host that one root is for, an unknown host's too`() {
        for (presented in listOf(arrayOf(leaf, i, iB), arrayOf(leaf, iB, i))) {
            for (host in listOf("api.corp.example", null)) {
                val e = run(pinned, host, *presented).evaluate()
                assertIs<Verdict.Accepted>(e.verdict, "$host")
                assertEquals(listOf(leaf, iB, b).map { it.bytesHash }, e.detail().reportedPathSha256s, "$host")
            }
        }
        assertEquals(false, rested(run(pinned, "api.corp.example").evaluate().verdict))
        assertEquals(true, rested(run(pinned, null).evaluate().verdict))
        assertEquals(null, rested(run(pinned, "www.corp.example").evaluate().verdict))
    }

    @Test
    fun `a match on the leaf that no root lifts ends the search, with the host unknown too`() {
        for (host in listOf("api.corp.example", null)) {
            val e = run(api, host, leaf, i, iB).evaluate()
            assertIs<Verdict.Rejected>(e.verdict, "$host")
            assertNull(e.detail().rewalkEnd, "$host")
        }
    }

    @Test
    fun `another root lifts the leaf for this host though another host's leaf is distrusted under every root`() {
        val mixed =
            condition("mixed", "api.corp.example", "www.corp.example", root = b) { host, isB ->
                host == "www.corp.example" || (host == "api.corp.example" && !isB)
            }
        assertIs<Verdict.Accepted>(run(mixed, "api.corp.example", leaf, i, iB).evaluate().verdict)
        assertEquals(false, rested(run(mixed, "www.corp.example", leaf, i, iB).evaluate().verdict))
        assertEquals(true, rested(run(mixed, null, leaf, i, iB).evaluate().verdict))
    }

    @Test
    fun `the shadow is asked about the same host`() {
        for ((host, expected) in listOf("api.corp.example" to false, "www.corp.example" to null, null to true)) {
            val evaluated = run(null, host).evaluate(keepAnswers = true)
            assertIs<Verdict.Accepted>(evaluated.verdict)
            val shadow = assertNotNull(evaluated.shadow(RevoktPolicy.DEFAULT.distrusting(api).form))
            assertEquals(expected, rested(shadow), "$host")
        }
    }
}
