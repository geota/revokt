// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import dev.revokt.CtStatus
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.ct.SctFixtures.sha256
import dev.revokt.engine.evaluate.CtFixtures
import dev.revokt.engine.evaluate.Run
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.Oid
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.parse.producer.ExternalCorpus
import dev.revokt.verify.JcaSignatureVerifier
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.io.File
import java.time.Instant
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Spec §5.7 over the CT seed of the large corpus (docs/dev/corpus.md): every final certificate valid on 2026-10-29 whose issuer the
 * issuer corpus holds, against Mozilla's list of that week. The list and the time are pinned with the corpus.
 */
class CtCorpusTest {
    private val verifier = JcaSignatureVerifier()

    private class Leaf(
        val certificate: ParsedCertificate,
        val issuer: ByteString,
    ) {
        val hasSctList = certificate.extensions(Oid.SCT_LIST).isNotEmpty()
    }

    private fun parsed(der: ByteArray): ParsedCertificate? =
        (CertificateParser.parse(der) as? CertificateParse.Parsed)?.certificate

    /** The key hash of the certificate of [bySubject] that signed [leaf], null when there is none. */
    private fun issuer(
        leaf: ParsedCertificate,
        bySubject: Map<ByteString, List<ByteArray>>,
    ): ByteString? =
        bySubject[leaf.rawIssuer().toByteString()]
            .orEmpty()
            .firstOrNull { spki ->
                val algorithm = leaf.tbs.signature.bytes(leaf.tbsBytes)
                verifier.verify(algorithm, spki, leaf.tbsBytes, leaf.envelope.signature) == VerifyResult.VERIFIED
            }?.toByteString()
            ?.sha256()

    private fun leaves(dir: File): List<Leaf> {
        val bySubject =
            ExternalCorpus.issuer.inputs
                .mapNotNull { parsed(it.der) }
                .groupBy({ it.rawSubject().toByteString() }, { it.rawSpki().toByteString() })
                .mapValues { (_, keys) -> keys.distinct().map(ByteString::toByteArray) }
        return ExternalCorpus.CT_SEED_SETS
            .flatMap { ExternalCorpus.ctSeedLines(dir, it) }
            .filter { it[3] == FINAL }
            .parallelStream()
            .map { line ->
                val leaf = parsed(Base64.getDecoder().decode(line[4])) ?: return@map null
                val validity = leaf.tbs.validity
                val from = validity.notBeforeMillis ?: return@map null
                val until = validity.notAfterMillis ?: return@map null
                if (NOW !in from..until) return@map null
                issuer(leaf, bySubject)?.let { Leaf(leaf, it) }
            }.toList()
            .filterNotNull()
    }

    private fun list(dir: File): CtLogList {
        val changeset = Json.parse(File(dir, "ct-seed/ct-logs.json").readBytes()) as JsonObject
        val records = (changeset["changes"] as JsonArray).items.map { it as JsonObject }
        return assertIs<CtLogRecords.Read.Logs>(CtLogRecords.read(records)).list
    }

    /** What `STRICT` says of [leaf] in a trust manager, which sees no TLS SCTs, with CRLite's answer clean. */
    private fun strict(
        leaf: Leaf,
        list: CtLogList,
    ): Verdict {
        val decision = CtFixtures.path(leaf.certificate, issuer = SctFixtures.OnPath(leaf.issuer))
        val logs = CtFixtures.logs(list).copy(sourceTimestampMillis = NOW)
        return Run(
            listOf(leaf.certificate.der),
            RevoktPolicy.STRICT,
            CtFixtures.withLogs(logs),
            origins = CtFixtures.origins,
            clock = { NOW },
            verifier = verifier,
        ) { decision }.evaluate().verdict
    }

    private fun judged(
        leaf: Leaf,
        list: CtLogList,
        issuer: ByteString = leaf.issuer,
    ): CtEvidence {
        val path = listOf(null, SctFixtures.OnPath(issuer))
        val signatures = SctSignatures(verifier, leaf.certificate.sha256())
        return CtEvidence.of(leaf.certificate, path, null, SctJudge(list, NOW, signatures))
    }

    @Test
    fun `every certificate of the seed with SCTs but one meets the policy, and under another issuer none does`() {
        val dir = ExternalCorpus.dir ?: return println("CT corpus: no large corpus on this run (-Prevokt.corpus)")
        val list = list(dir)
        val leaves = leaves(dir)
        val (with, without) = leaves.partition { it.hasSctList }
        val failed =
            with
                .parallelStream()
                .filter { leaf -> strict(leaf, list).let { it is Verdict.Rejected || CtFixtures.ct(it) != MET } }
                .toList()
        println("CT corpus: ${leaves.size} certificates, ${without.size} without SCTs, ${failed.size} that fail")
        assertEquals(listOf(EMPTY_LIST), failed.map { it.certificate.sha256().hex() })
        val pinned = judged(failed.single(), list)
        assertEquals(false to false, pinned.met to pinned.couldMeet)
        assertEquals(emptySet(), pinned.unjudged)
        assertEquals(emptyList(), pinned.failures)
        assertTrue(without.none { judged(it, list).couldMeet })
        assertTrue(without.all { (strict(it, list) as? Verdict.Rejected)?.rejectingRule == Rule.CT_UNVERIFIED })
        val other = "another issuer".encodeToByteArray().toByteString().sha256()
        assertTrue(with.filterIndexed { i, _ -> i % 50 == 0 }.none { judged(it, list, other).couldMeet })
        assertEquals(38_953 to 141, with.size to without.size)
    }

    private companion object {
        const val FINAL = "0"

        /** Met, with nothing left unjudged. */
        val MET = CtFixtures.finding(CtStatus.MET)

        /** A CA's test certificate for a name under `.invalid`, whose SCT list is empty: browsers refuse it too. */
        const val EMPTY_LIST = "c7b0d81ed4a8b9d000db312a23ea0e57be273f302b04682483ebce42e7d8e571"

        /** The start of the seed's top-up (`ct-seed/crtsh.json`). */
        val NOW = Instant.parse("2026-10-29T14:02:24Z").toEpochMilli()
    }
}
