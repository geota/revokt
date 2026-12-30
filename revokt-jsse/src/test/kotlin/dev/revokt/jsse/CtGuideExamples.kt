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
import dev.revokt.or
import java.security.MessageDigest
import java.security.cert.X509Certificate

// The Kotlin of docs/guide/certificate-transparency.md: CtGuideExamplesTest compares each region with the guide's block, and
// runs it.

// region require
// Revokt { ...; policy = RevoktPolicy.DEFAULT.requiringCt() }
fun RevoktPolicy.requiringCt(): RevoktPolicy =
    newBuilder()
        .rule(Rule.CT_NOT_MET, Outcome.REJECT)
        .rule(Rule.CT_UNVERIFIED, Outcome.REJECT)
        .rule(Rule.CT_LIST_UNUSABLE, Outcome.REJECT)
        .rule(Rule.NO_ISSUER, Outcome.REJECT)
        .rule(Rule.PARSE_FAILED, Outcome.REJECT)
        .rule(Rule.ENGINE_ERROR, Outcome.REJECT)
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
// Revokt { ...; policy = ctExceptUnder(privateRoot) }
fun ctExceptUnder(privateRoot: X509Certificate): RevoktPolicy {
    val root = Exemption.anchorCertIn(listOf(sha256Of(privateRoot)))
    return RevoktPolicy.DEFAULT
        .requiringCt()
        .newBuilder()
        .exempt(Rule.CT_NOT_MET, root)
        .exempt(Rule.CT_UNVERIFIED, root)
        .exempt(Rule.CT_LIST_UNUSABLE, root)
        .build()
}

fun sha256Of(root: X509Certificate): ByteArray = MessageDigest.getInstance("SHA-256").digest(root.encoded)
// endregion private

// region host
// Revokt { ...; policy = ctExceptFor(listOf("api.example.com")) }
fun ctExceptFor(hosts: List<String>): RevoktPolicy =
    RevoktPolicy.DEFAULT
        .requiringCt()
        .newBuilder()
        .exempt(Rule.CT_UNVERIFIED, Exemption.hostIn(hosts))
        .build()
// endregion host

// region joined
// Revokt { ...; policy = ctExcept(privateRoot, listOf("api.example.com")) }
fun ctExcept(
    privateRoot: X509Certificate,
    hosts: List<String>,
): RevoktPolicy {
    val root = Exemption.anchorCertIn(listOf(sha256Of(privateRoot)))
    return RevoktPolicy.DEFAULT
        .requiringCt()
        .newBuilder()
        .exempt(Rule.CT_NOT_MET, root)
        .exempt(Rule.CT_UNVERIFIED, root or Exemption.hostIn(hosts)) // import dev.revokt.or
        .exempt(Rule.CT_LIST_UNUSABLE, root)
        .build()
}
// endregion joined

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
// Revokt { ...; policy = ctOnceThereIsAList() }
fun ctOnceThereIsAList(): RevoktPolicy =
    RevoktPolicy.DEFAULT
        .requiringCt()
        .newBuilder()
        .rule(Rule.CT_LIST_UNUSABLE, Outcome.ALLOW)
        .build()
// endregion offline
