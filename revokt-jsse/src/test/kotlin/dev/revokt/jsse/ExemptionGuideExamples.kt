// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.CompiledExemption
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.RevoktEvent
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import java.security.MessageDigest
import java.security.cert.X509Certificate

// The Kotlin of docs/guide/exemptions.md: ExemptionGuideTest compares each region with the guide's block, and runs it.

// region company
// Revokt { ...; policy = strictExceptCompany(COMPANY_CA_JSON) }
fun strictExceptCompany(exemptionJson: String): RevoktPolicy {
    val company = CompiledExemption.parse(exemptionJson)
    return RevoktPolicy.STRICT
        .newBuilder()
        .exempt(Rule.NO_SCTS, company)
        .exempt(Rule.NOT_ENROLLED, company)
        .exempt(Rule.ISSUER_UNKNOWN_TO_MOZILLA, company)
        .build()
}
// endregion company

// region root
// Revokt { ...; policy = strictExceptUnder(privateRoot) }
fun strictExceptUnder(privateRoot: X509Certificate): RevoktPolicy {
    val sha256 = MessageDigest.getInstance("SHA-256").digest(privateRoot.encoded)
    val root = Exemption.anchorCertIn(listOf(sha256))
    return RevoktPolicy.STRICT
        .newBuilder()
        .exempt(Rule.NO_SCTS, root)
        .exempt(Rule.NOT_ENROLLED, root)
        .exempt(Rule.ISSUER_UNKNOWN_TO_MOZILLA, root)
        .exempt(Rule.NO_DATA, root)
        .exempt(Rule.STALE, root)
        .exempt(Rule.CT_UNVERIFIED, root)
        .exempt(Rule.CT_LIST_UNUSABLE, root)
        .exempt(Rule.MTC_UNCHECKED, root)
        .build()
}
// endregion root

// region platform
// Revokt { ...; policy = needingPath(PLATFORM_ONLY_JSON) }
fun needingPath(exemptionJson: String): RevoktPolicy =
    RevoktPolicy.DEFAULT
        .newBuilder()
        .rule(Rule.NO_ISSUER, Outcome.REJECT)
        .exempt(Rule.NO_ISSUER, CompiledExemption.parse(exemptionJson))
        .build()
// endregion platform

// region watch
// Revokt { ...; shadowPolicy = strictExceptCompany(COMPANY_CA_JSON) }
// revokt.addListener(Lifted { host, rules -> report(host, rules) }, executor)
class Lifted(
    private val report: (host: String?, rules: List<Rule>) -> Unit,
) : RevoktListener {
    override fun onVerdict(event: RevoktEvent) {
        val findings = event.shadowVerdict?.findings.orEmpty()
        val rules = findings.filterIsInstance<Finding.Exempted>().map { it.rule }
        if (rules.isNotEmpty()) report(event.host, rules)
    }
}
// endregion watch
