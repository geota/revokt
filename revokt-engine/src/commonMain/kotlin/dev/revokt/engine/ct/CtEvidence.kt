// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import dev.revokt.CtUnjudged
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.parse.SctReader
import dev.revokt.engine.parse.SctSignedData
import dev.revokt.engine.parse.Validity
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.verify.Classified

/**
 * The SCTs of one connection once judged (spec §5.7): the answers for those [embedded] in the leaf and those from the
 * [tls] extension, held to the policy ("The policy"), under which embedded ones must name [embeddedLogs] logs.
 */
internal class CtEvidence(
    private val embedded: List<SctAnswer>,
    private val tls: List<SctAnswer>,
    private val embeddedLogs: Int,
) {
    /** Whether the verified SCTs meet the policy. */
    val met: Boolean get() = meets { (it as? SctAnswer.Good)?.log }

    /** Whether they would if every unjudged SCT were verified too. */
    val couldMeet: Boolean get() = meets { (it as? SctAnswer.Good)?.log ?: (it as? SctAnswer.Unjudged)?.log }

    private val open: List<SctAnswer.Unjudged> get() = (embedded + tls).filterIsInstance<SctAnswer.Unjudged>()

    /** Why SCTs that could count were not judged; empty when all were. */
    val unjudged: Set<CtUnjudged> get() = open.mapTo(LinkedHashSet()) { it.reason }

    /** The verifier's failures, in order: `UNSUPPORTED` answers and throws. */
    val failures: List<Classified> get() = open.mapNotNull { it.failure }

    private fun meets(log: (SctAnswer) -> CtLog?): Boolean =
        enough(tls.mapNotNull(log), TLS_LOGS) || enough(embedded.mapNotNull(log), embeddedLogs)

    /** One log is one object of the list, so a set of them holds each log once. */
    private fun enough(
        logs: List<CtLog>,
        needed: Int,
    ): Boolean = logs.toSet().size >= needed && logs.mapTo(HashSet()) { it.operator }.size >= OPERATORS

    companion object {
        private const val OPERATORS = 2
        private const val TLS_LOGS = 2
        private const val SHORT_LIVED_MILLIS = 180L * 24 * 60 * 60 * 1_000

        /**
         * The SCTs of [leaf] on [path], leaf first, whose second certificate is the issuer, and those of [tlsScts], the TLS
         * extension's list as received: empty when none was sent, null when it was not observed. Throws when [judge] holds another leaf's answers.
         */
        fun of(
            leaf: ParsedCertificate,
            path: List<PathMatchCertificate?>,
            tlsScts: ByteArray?,
            judge: SctJudge,
        ): CtEvidence {
            judge.requireLeaf(leaf)
            val issuer =
                when {
                    path.size < 2 -> SctIssuer.None
                    else -> path[1]?.let { SctIssuer.Key(it.spkiHash) } ?: SctIssuer.Unreadable
                }
            val embedded =
                SctReader.embedded(leaf)?.let { scts ->
                    judge.embedded(scts.items, issuer) { sct, key -> SctSignedData.embedded(sct, key, scts.precertTbs) }
                }
            val tls = tlsScts?.let(SctReader::read)?.let { judge.tls(it) { sct -> SctSignedData.tls(sct, leaf) } }
            return CtEvidence(embedded.orEmpty(), tls.orEmpty(), embeddedLogs(leaf.tbs.validity))
        }

        /** 2 logs for a certificate valid for at most 180 days, else 3, as for one whose dates say nothing. */
        fun embeddedLogs(validity: Validity): Int {
            val from = validity.notBeforeMillis
            val until = validity.notAfterMillis
            val short = from != null && until != null && until >= from && until - from <= SHORT_LIVED_MILLIS
            return if (short) 2 else 3
        }
    }
}
