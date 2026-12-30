// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.evaluate

import dev.revokt.Exemption
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import okio.ByteString

/** The spec §8 "Enterprise-CA recipe" for a private root of certificate hash [root]: one `exempt` for each of its rules. */
internal fun RevoktPolicy.Builder.exemptPrivateCa(root: ByteString): RevoktPolicy.Builder {
    val anchor = Exemption.anchorCertIn(listOf(root.toByteArray()))
    return exempt(Rule.NO_SCTS, anchor)
        .exempt(Rule.NOT_ENROLLED, anchor)
        .exempt(Rule.ISSUER_UNKNOWN_TO_MOZILLA, anchor)
        .exempt(Rule.MTC_UNCHECKED, anchor)
        .exempt(Rule.CT_UNVERIFIED, anchor)
        .exempt(Rule.CT_LIST_UNUSABLE, anchor)
        .exempt(Rule.NO_DATA, anchor)
        .exempt(Rule.STALE, anchor)
}
