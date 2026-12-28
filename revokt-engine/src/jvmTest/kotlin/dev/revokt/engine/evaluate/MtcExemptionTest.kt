// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class, dev.revokt.RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.Exemption
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.bytesHash
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/** Spec §8's enterprise-CA recipe over a private Merkle Tree CA, under `STRICT` (spec §5.1 step 3 "MTC path"). */
class MtcExemptionTest {
    private val ca = WalkerCerts.cert(BoringMtc.ca).bytesHash.toByteArray()

    private fun strict(configure: RevoktPolicy.Builder.() -> Unit): RevoktPolicy =
        RevoktPolicy.STRICT
            .newBuilder()
            .apply(configure)
            .build()

    @Test
    fun `exemptAnchors over a private MTC CA accepts its certificates, and no other CA's`() {
        val policy = strict { exemptAnchors(listOf(ca)) }
        val other = MtcWorld()
        for (route in PlatformRoute.entries) {
            val rig = mtcRig(listOf(BoringMtc.ca, other.ca.der), policy)
            val v = assertIs<Verdict.Accepted>(route.evaluate(rig, BoringMtc.path), "$route")
            assertEquals(setOf(Rule.MTC_UNCHECKED), v.rules)
            assertEquals(Rule.MTC_UNCHECKED, assertIs<Verdict.Rejected>(route.evaluate(rig, other.path)).rule)
        }
    }

    @Test
    fun `an exemption of NO_SCTS does not cover an MTC`() {
        val policy = strict { exempt(Rule.NO_SCTS, Exemption { true }) }
        for (route in PlatformRoute.entries) {
            val rig = mtcRig(listOf(BoringMtc.ca), policy, engine = StubEngine.always(CrliteQueryResult.NO_SCTS))
            val v = assertIs<Verdict.Rejected>(route.evaluate(rig, BoringMtc.path), "$route")
            assertEquals(setOf(Rule.MTC_UNCHECKED), v.rules)
        }
    }
}
