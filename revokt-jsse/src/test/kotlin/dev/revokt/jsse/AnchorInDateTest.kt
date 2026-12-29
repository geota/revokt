// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Exemption
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import org.junit.jupiter.api.Timeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** An exemption by anchor does not see the root of a path out of date, whatever the rule (spec §4), over TLS. */
@Timeout(value = 120, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class AnchorInDateTest : ExemptionFixtures() {
    private val exempt = listOf(sha256(privateRoot.certificate.encoded))

    /** Each rule that `exemptAnchors` covers and a path the walker found can fire, but CT's, which `CtExpiredPathTest` has. */
    private val rules =
        listOf(Rule.NO_SCTS, Rule.NOT_ENROLLED, Rule.ISSUER_UNKNOWN_TO_MOZILLA, Rule.NO_DATA, Rule.STALE)

    @Test
    fun `an expired certificate of the exempt root does not let another root's server through`() {
        assertTrue(accepts(trusted, attack))
        val host = "shop.example"
        val lifted = ArrayList<String>()
        for (rule in rules) {
            for ((name, policy) in mapOf(
                "anchorIn" to RevoktPolicy.STRICT.newBuilder().exempt(rule, Exemption.anchorIn(exempt)),
                "exemptAnchors" to RevoktPolicy.STRICT.newBuilder().exemptAnchors(exempt),
            )) {
                for (feed in listOf(true, false)) {
                    answering(rule, policy.build(), feed).use { revokt ->
                        val what = "$name, $rule, feed: $feed"
                        assertEquals(null, handshake(revokt, company, host), what)
                        assertEquals(rule, handshake(revokt, honest, host), what)
                        if (handshake(revokt, attack, host) != rule) lifted += what
                    }
                }
            }
        }
        assertEquals(emptyList(), lifted)
    }
}
