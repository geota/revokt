// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.upki

import dev.revokt.CrliteQuery
import dev.revokt.CrliteSct
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import okio.ByteString.Companion.toByteString
import java.io.File
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream
import javax.security.auth.x500.X500Principal

/**
 * The cross-engine suite's chains (#142): the large corpus's CT seed leaves (`ct-seed/logs/` and `ct-seed/crtsh/`,
 * docs/dev/corpus.md), each with the index issuer it is paired with. revokt-corpus holds leaves, not chains, so the
 * issuer is taken from the corpus's own pairing, as `CtSeedTest` and `IndexIssuers` in revokt-engine's tests make it: a
 * leaf is of an index issuer when the test JDK verifies its signature under the key of an issuer-corpus certificate
 * whose subject is the leaf's issuer and whose SPKI hashes to an index key. No walk is run (spec §11's 0.3 row).
 *
 * Each query is extracted once by revokt's parser (spec §3.2, test-plan.md §9): the index key as the issuer SPKI hash,
 * the leaf's `rawSerial` and the SCTs §9.2 keeps. A leaf revokt does not parse never reaches an engine (it is
 * `PARSE_FAILED` before step 7) and is counted.
 */
internal object CtSeedQueries {
    /** The CT seed's shard sets: the log sample, then the crt.sh top-up. */
    private val SETS = listOf("logs", "crtsh")
    private const val SHARDS = 16

    /** One distinct query and the first leaf (`ct-seed/<sha256>`) it came from. */
    class Named(
        val leaf: String,
        val query: CrliteQuery,
    )

    /** What the extraction read and kept. */
    class Extracted(
        val queries: List<Named>,
        val leaves: Int,
        val notOfIndexIssuer: Int,
        val parseFailed: List<String>,
        val withoutScts: Int,
    ) {
        override fun toString(): String =
            "$leaves CT seed leaves, ${leaves - notOfIndexIssuer} of index issuers, " +
                "${parseFailed.size} not parsed by revokt, ${queries.size} distinct queries ($withoutScts without SCTs)"
    }

    /** The queries of the CT seed in the revokt-corpus checkout [corpus], over the index keys [indexKeys] (hex). */
    fun extract(
        corpus: File,
        indexKeys: Set<String>,
    ): Extracted {
        val issuers = indexIssuers(File(corpus, "issuer"), indexKeys)
        check(
            issuers.values
                .flatten()
                .map { it.first }
                .toSet() == indexKeys,
        ) {
            "index keys without an issuer-corpus certificate the JDK reads"
        }
        val out = LinkedHashMap<CrliteQuery, String>()
        val parseFailed = ArrayList<String>()
        var leaves = 0
        var notOfIndexIssuer = 0
        val shards = SETS.flatMap { set -> (0 until SHARDS).map { set to it } }
        for ((set, shard) in shards) {
            val lines = shard(corpus, set, shard)
            leaves += lines.size
            // Signature verification dominates: verified in parallel, kept in shard order.
            val extracted = lines.parallelStream().map { (name, der) -> name to query(der, issuers) }.toList()
            for ((name, query) in extracted) {
                when (query) {
                    null -> notOfIndexIssuer++
                    PARSE_FAILED -> parseFailed += name
                    else -> out.putIfAbsent(query, name)
                }
            }
        }
        return Extracted(
            out.map { (q, leaf) -> Named(leaf, q) },
            leaves,
            notOfIndexIssuer,
            parseFailed,
            out.keys.count { it.scts.isEmpty() },
        )
    }

    /** A sentinel for a leaf of an index issuer that revokt's parser fails. */
    private val PARSE_FAILED: CrliteQuery =
        CrliteQuery
            .Builder()
            .issuerSpkiHash(ByteArray(32))
            .serial(byteArrayOf())
            .build()

    /** [der]'s query, [PARSE_FAILED] when revokt does not parse it, null when it is not of an index issuer. */
    private fun query(
        der: ByteArray,
        issuers: Map<X500Principal, List<Pair<String, PublicKey>>>,
    ): CrliteQuery? {
        val leaf = jdk(der)
        val key = leaf?.let { l -> issuers[l.issuerX500Principal].orEmpty().firstOrNull { verifies(l, it.second) } }
        if (key == null) return null
        val parse = CertificateParser.parse(der)
        if (parse !is CertificateParse.Parsed) return PARSE_FAILED
        return CrliteQuery
            .Builder()
            .issuerSpkiHash(key.first.hexToByteArray())
            .serial(parse.certificate.rawSerial())
            .scts(
                parse.certificate.fields.scts
                    .map { CrliteSct.of(it.logId, it.timestamp) },
            ).build()
    }

    /** One shard's leaves (`ct-seed/<set>/<digit>.tsv.gz`): name and DER, each line's sha256 checked against its DER. */
    private fun shard(
        corpus: File,
        set: String,
        shard: Int,
    ): List<Pair<String, ByteArray>> {
        val file = File(corpus, "ct-seed/$set/${"%x".format(shard)}.tsv.gz")
        check(file.isFile) { "$file: a shard is missing" }
        return GZIPInputStream(file.inputStream()).bufferedReader().useLines { lines ->
            lines
                .filter { it.isNotBlank() }
                .map { line ->
                    val f = line.split('\t')
                    val der = Base64.getDecoder().decode(f[4])
                    check(
                        der.toByteString().sha256().hex() == f[0],
                    ) { "ct-seed leaf ${f[0]}: its DER hashes otherwise" }
                    "ct-seed/${f[0]}" to der
                }.toList()
        }
    }

    /**
     * The issuer corpus's certificates whose SPKI (as revokt's parser reads it) hashes to one of [indexKeys], as the
     * test JDK reads them, by subject: the snapshots `ExternalCorpus.issuer` in revokt-engine's tests reads.
     */
    private fun indexIssuers(
        root: File,
        indexKeys: Set<String>,
    ): Map<X500Principal, List<Pair<String, PublicKey>>> {
        val ders = LinkedHashMap<String, ByteArray>()

        fun add(text: String) = pemBlocks(text).forEach { ders.putIfAbsent(it.toByteString().sha256().hex(), it) }
        add(File(root, "ccadb-mozilla-unexpired/MozillaAllUnexpiredPEMs.csv").readText())
        listed(File(root, "ccadb-all/pems")) { it.name.endsWith(".csv") }.forEach { add(it.readText()) }
        // The records export's certificates the PEM export lacks, fetched from crt.sh (PROVENANCE); optional, as
        // ExternalCorpus reads it.
        File(root, "ccadb-all/crtsh")
            .listFiles { f -> f.name.endsWith(".pem") }
            .orEmpty()
            .sorted()
            .forEach { add(it.readText()) }
        ZipInputStream(File(root, "mozilla-intermediates/security-state--intermediates.zip").inputStream()).use { z ->
            generateSequence { z.nextEntry }.forEach { _ -> add(String(z.readBytes(), Charsets.ISO_8859_1)) }
        }
        listed(File(root, "jdk-cacerts")) { it.name.endsWith(".txt") }.forEach { add(it.readText()) }
        listed(File(root, "aosp/files")) { true }.forEach { add(String(it.readBytes(), Charsets.ISO_8859_1)) }
        return ders.values
            .mapNotNull { der ->
                val parsed = (CertificateParser.parse(der) as? CertificateParse.Parsed)?.certificate
                val key =
                    parsed
                        ?.rawSpki()
                        ?.toByteString()
                        ?.sha256()
                        ?.hex()
                        ?.takeIf { it in indexKeys }
                key?.let { k -> jdk(der)?.let { Triple(k, it.subjectX500Principal, it.publicKey) } }
            }.groupBy({ it.second }, { it.first to it.third })
    }

    private fun listed(
        dir: File,
        filter: (File) -> Boolean,
    ): List<File> = checkNotNull(dir.listFiles()) { "$dir is missing" }.filter(filter).sorted()

    /** One factory per thread: leaves are read in parallel, and the JDK does not promise a shared one is safe. */
    private val factory = ThreadLocal.withInitial { CertificateFactory.getInstance("X.509") }

    private fun jdk(der: ByteArray): X509Certificate? =
        runCatching { factory.get().generateCertificate(der.inputStream()) as X509Certificate }.getOrNull()

    private fun verifies(
        leaf: X509Certificate,
        key: PublicKey,
    ): Boolean = runCatching { leaf.verify(key) }.isSuccess

    /** The DER of every PEM `CERTIFICATE` block in [text] (a CSV field, a PEM bundle, a store file). */
    private fun pemBlocks(text: String): List<ByteArray> =
        Regex("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s\"']*?)-----END CERTIFICATE-----")
            .findAll(text)
            .map { m ->
                Base64.getDecoder().decode(m.groupValues[1].filter { it.isLetterOrDigit() || it in "+/=" })
            }.toList()
}
