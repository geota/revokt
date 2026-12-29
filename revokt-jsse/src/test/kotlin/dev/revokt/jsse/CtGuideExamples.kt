// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.CtStatus
import dev.revokt.EvaluationRequest
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Verdict
import java.security.MessageDigest
import java.security.cert.X509Certificate

// The Kotlin of docs/guide/certificate-transparency.md: CtGuideExamplesTest compares each region with the guide's block, and
// runs it.

// region require
fun RevoktPolicy.requiringCt(): RevoktPolicy =
    newBuilder()
        .rule(Rule.CT, Outcome.REJECT)
        .rule(Rule.CT_UNVERIFIED, Outcome.REJECT)
        .rule(Rule.CT_LIST_UNUSABLE, Outcome.REJECT)
        .rule(Rule.NO_ISSUER, Outcome.REJECT)
        .build()
// endregion require

// region watch
// Revokt { ...; watchCt() }
fun Revokt.Builder.watchCt() {
    shadowPolicy = policy.requiringCt()
}
// endregion watch

// region why
fun ctStatus(verdict: Verdict): CtStatus? =
    verdict.findings
        .filterIsInstance<Finding.Ct>()
        .firstOrNull()
        ?.status
// endregion why

// region private
fun RevoktPolicy.withoutCtUnder(privateRoot: X509Certificate): RevoktPolicy {
    val sha256 = MessageDigest.getInstance("SHA-256").digest(privateRoot.encoded)
    val root = Exemption.anchorIn(listOf(sha256))
    return newBuilder()
        .exempt(Rule.CT, root)
        .exempt(Rule.CT_UNVERIFIED, root)
        .exempt(Rule.CT_LIST_UNUSABLE, root)
        .build()
}
// endregion private

// region host
fun RevoktPolicy.withoutCtFor(hosts: List<String>): RevoktPolicy =
    newBuilder().exempt(Rule.CT_UNVERIFIED, Exemption.hostIn(hosts)).build()
// endregion host

// region ask
// path: as your platform verified it, server first and root last. scts: as the extension held them.
fun mayConnect(
    revokt: Revokt,
    path: List<X509Certificate>,
    host: String,
    scts: ByteArray?,
): Boolean {
    val request =
        EvaluationRequest
            .Builder()
            .verifiedPath(path.map { it.encoded })
            .host(host)
            .tlsScts(scts)
            .build()
    return revokt.evaluator.evaluate(request) is Verdict.Accepted
}
// endregion ask

// region offline
fun RevoktPolicy.allowingNoCtList(): RevoktPolicy = newBuilder().rule(Rule.CT_LIST_UNUSABLE, Outcome.ALLOW).build()
// endregion offline
