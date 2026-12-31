// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.DistrustCondition
import dev.revokt.Enforcement
import dev.revokt.Exemption
import dev.revokt.Outcome
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktEvent
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.testing.TestOutputs
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

// The Kotlin of docs/guide/distrusting-keys.md: GuideExamplesTest compares each region with the guide's block, and it and
// GuideRunbookTest run them.

// region watch
// Revokt { ...; watch(CONDITION_JSON) }
fun Revokt.Builder.watch(conditionJson: String) {
    val condition = DistrustCondition.parse(conditionJson)
    shadowPolicy = policy.newBuilder().distrustWhen(condition).build()
}
// endregion watch

// region listen
// revokt.addListener(NewRefusals { host, rules -> report(host, rules) }, executor)
class NewRefusals(
    private val report: (host: String?, rules: Set<Rule>) -> Unit,
) : RevoktListener {
    override fun onVerdict(event: RevoktEvent) {
        val shadow = event.shadowVerdict
        if (event.verdict is Verdict.Accepted && shadow is Verdict.Rejected) report(event.host, shadow.firedRules)
    }
}
// endregion listen

// region enforce
fun enforce(
    revokt: Revokt,
    conditionJson: String,
) {
    val condition = DistrustCondition.parse(conditionJson)
    revokt.policy =
        revokt.policy
            .newBuilder()
            .distrustWhen(condition)
            .build()
}
// endregion enforce

// region exempt
fun RevoktPolicy.trusting(privateRoot: X509Certificate): RevoktPolicy {
    val sha256 = MessageDigest.getInstance("SHA-256").digest(privateRoot.encoded)
    return newBuilder().exempt(Rule.DISTRUST_CONDITION, Exemption.anchorCertIn(listOf(sha256))).build()
}
// endregion exempt

// region unchecked
fun RevoktPolicy.connectingUnchecked(): RevoktPolicy =
    newBuilder().rule(Rule.DISTRUST_CONDITION_UNCHECKED, Outcome.ALLOW).build()
// endregion unchecked

// region hash
@OptIn(RevoktTestingApi::class)
fun keyHash(caFile: File): String {
    val certificates = caFile.inputStream().use { CertificateFactory.getInstance("X.509").generateCertificates(it) }
    val ca = certificates.single() as X509Certificate
    val read = TestOutputs.presentedChainOf(listOf(ca))
    require(read.parsed(0)) { "revokt cannot read this certificate" }
    return read.spkiSha256(0).joinToString("") { "%02x".format(it) }
}
// endregion hash

// region explain
fun refusedByCondition(failure: Throwable): Boolean =
    generateSequence(failure) { it.cause }
        .filterIsInstance<RevoktCertificateException>()
        .any {
            it.verdict?.rejectingRule == Rule.DISTRUST_CONDITION ||
                it.verdict?.rejectingRule == Rule.DISTRUST_CONDITION_UNCHECKED
        }
// endregion explain

// region check
fun isEnforcing(revokt: Revokt): Boolean =
    revokt.state.value.lifecycle == RevoktLifecycle.STARTED &&
        revokt.enforcement == Enforcement.ENFORCE &&
        revokt.policy.distrustCondition != null &&
        revokt.policy.outcome(Rule.DISTRUST_CONDITION) == Outcome.REJECT &&
        revokt.policy.outcome(Rule.DISTRUST_CONDITION_UNCHECKED) == Outcome.REJECT
// endregion check
