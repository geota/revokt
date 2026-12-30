// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.policy.basicReason
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException

/**
 * What a trust manager throws at flow step 4 (spec §4, §5.1): the policy rejected a chain the platform accepted, under
 * `Enforcement.ENFORCE`. [verdict] is the `Rejected` verdict, `@Transient`, so it is null only after deserialisation.
 * The immediate cause is a `CertPathValidatorException` whose reason is the rule's per-rule constant (§4 `Rule →
 * BasicReason`): `REVOKED` for `Rule.REVOKED`, `DENYLIST`, `ONECRL` and `CRLSET`, `UNDETERMINED_REVOCATION_STATUS` for
 * every unevaluable, non-answer and data-quality rule, so a `NO_DATA`, budget or `STRICT` rejection is never triaged as
 * a revocation. Consumers match on the verdict's rule or the cause's reason, never on the message. In revokt-engine's
 * jvmMain beside that map (`java.security.cert` is not commonMain), so the `Rule` model test asserts it for every rule.
 */
public class RevoktCertificateException(
    verdict: Verdict.Rejected,
) : CertificateException(message(verdict), cause(verdict)) {
    @Transient
    public val verdict: Verdict.Rejected? = verdict
}

private fun message(verdict: Verdict.Rejected): String =
    "revokt rejected the chain: ${verdict.rejectingRule} (path ${verdict.path.status}" +
        (verdict.path.reason?.let { "($it)" } ?: "") + ")"

/** The cause: no certificate path, so index -1, as `CertPathValidatorException`'s constructor requires then. */
private fun cause(verdict: Verdict.Rejected): CertPathValidatorException =
    CertPathValidatorException(message(verdict), null, null, -1, verdict.rejectingRule.basicReason())
