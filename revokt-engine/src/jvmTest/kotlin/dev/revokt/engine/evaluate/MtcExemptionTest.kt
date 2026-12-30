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
    fun `MTC_UNCHECKED exempted under a private MTC CA accepts its certificates, and no other CA's`() {
        val policy = strict { exempt(Rule.MTC_UNCHECKED, Exemption.anchorCertIn(listOf(ca))) }
        val other = MtcWorld()
        for (route in PlatformRoute.entries) {
            val rig = mtcRig(listOf(BoringMtc.ca, other.ca.der), policy)
            val v = assertIs<Verdict.Accepted>(route.evaluate(rig, BoringMtc.path), "$route")
            assertEquals(setOf(Rule.MTC_UNCHECKED), v.firedRules)
            assertEquals(Rule.MTC_UNCHECKED, assertIs<Verdict.Rejected>(route.evaluate(rig, other.path)).rejectingRule)
        }
    }

    @Test
    fun `an exemption of NO_SCTS does not cover an MTC`() {
        val policy = strict { exempt(Rule.NO_SCTS, Exemption { true }) }
        for (route in PlatformRoute.entries) {
            val rig = mtcRig(listOf(BoringMtc.ca), policy, engine = StubEngine.always(CrliteQueryResult.NO_SCTS))
            val v = assertIs<Verdict.Rejected>(route.evaluate(rig, BoringMtc.path), "$route")
            assertEquals(setOf(Rule.MTC_UNCHECKED), v.firedRules)
        }
    }

    @Test
    fun `an exemption by the anchor still finds an MTC path that is out of date, since the platform verified it`() {
        // A path revokt built, out of date, shows an exemption of ONECRL no anchor (onecrl.md §4 "In date").
        for (dates in listOf(IN_DATE, OUT_OF_DATE)) {
            val m = MtcWorld(caValidity = dates, leafValidity = dates)
            val anchor = Exemption.anchorCertIn(listOf(m.ca.bytesHash.toByteArray()))
            val policy =
                RevoktPolicy.DEFAULT
                    .newBuilder()
                    .exempt(Rule.ONECRL, anchor)
                    .build()
            for (route in PlatformRoute.entries) {
                val rig = mtcRig(listOf(m.ca.der), policy, onecrl(m.ca))
                val v = assertIs<Verdict.Accepted>(route.evaluate(rig, m.path), "$route")
                assertEquals(setOf(Rule.ONECRL, Rule.MTC_UNCHECKED), v.firedRules)
            }
        }
    }
}
