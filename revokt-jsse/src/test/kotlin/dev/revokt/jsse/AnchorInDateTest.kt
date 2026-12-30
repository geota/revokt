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

    /** `STRICT` with the exempt root in each of the two helpers, by the helper's name. */
    private fun helpers(rule: Rule): Map<String, RevoktPolicy> =
        mapOf(
            "anchorCertIn" to
                RevoktPolicy.STRICT
                    .newBuilder()
                    .exempt(rule, Exemption.anchorCertIn(exempt))
                    .build(),
            "exemptAnchors" to
                RevoktPolicy.STRICT
                    .newBuilder()
                    .exemptAnchors(exempt)
                    .build(),
        )

    /** Whether the attacker's server is let through; the company's own always is, and the public CA's without the trick never. */
    private fun lifts(
        rule: Rule,
        policy: RevoktPolicy,
        feed: Boolean,
        what: String,
    ): Boolean =
        answering(rule, policy, feed).use { revokt ->
            assertEquals(null, handshake(revokt, company, HOST), what)
            assertEquals(rule, handshake(revokt, honest, HOST), what)
            val refused = refusal(revokt, attack, HOST) ?: return true
            assertEquals(rule, refused.rejectingRule, what)
            // The search, which the feed's CT log list starts, reports the platform's path; without it the expired one stands.
            val reported = if (feed) otherRoot else privateRoot
            assertEquals(hash(reported), refused.path.anchorCertSha256?.let(::hex), what)
            false
        }

    @Test
    fun `an expired certificate of the exempt root does not let another root's server through`() {
        assertTrue(accepts(trusted, attack))
        val lifted =
            rules.flatMap { rule ->
                helpers(rule).flatMap { (name, policy) ->
                    listOf(true, false).map { "$name, $rule, feed: $it" to it }.filter { (what, feed) ->
                        lifts(rule, policy, feed, what)
                    }
                }
            }
        assertEquals(emptyList(), lifted)
    }

    private companion object {
        const val HOST = "shop.example"
    }
}
