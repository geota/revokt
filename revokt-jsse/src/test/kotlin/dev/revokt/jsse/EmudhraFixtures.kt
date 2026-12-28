// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.ChromeCrlSet
import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.FilterFormat
import dev.revokt.GenerationFiles
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.crlset.CrlSetGeneration
import dev.revokt.engine.crlset.CrlSetRead
import dev.revokt.engine.crlset.CrlSetStore
import dev.revokt.engine.crlset.CrxArchive
import dev.revokt.engine.generation.CrliteHandle
import dev.revokt.engine.json.CanonicalJson
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.onecrl.OneCrlRecords
import dev.revokt.engine.onecrl.OneCrlSet
import dev.revokt.engine.store.InMemoryStorage
import dev.revokt.verify.JcaSignatureVerifier
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/**
 * The recorded public data of the eMudhra suite (intermediates.md "The eMudhra suite", B124, B139), all of it already
 * in the corpora (docs/dev/corpus.md); nothing here is added for the suite:
 * - **Committed** (`corpus/`): Firefox's bundled OneCRL list at `cac25a6` (`-Drevokt.onecrlCorpus`), which holds the 12
 *   records citing bug 2083382; Google's low-memory CRLSet of `Sequence` 10970 (`-Drevokt.crlsetCorpus`), whose
 *   `BlockedSPKIs` hold the six listed eMudhra keys; and Chromium's `cert_verify_proc_blocklist.inc` at `87c0b533`
 *   (`-Drevokt.denylistCorpus`), whose `kSPKIBlockList` holds them too.
 * - **Large** (`-Drevokt.corpus`, revokt-corpus `v8`): the eight "EM DV TLS CA - G3B" leaves of the CT seed
 *   (`ct-seed/logs/`), G3B's two CCADB certificates and their roots (`issuer/ccadb-all/pems/`), and the intermediates
 *   collection as recorded on 2026-10-23 (`issuer/mozilla-intermediates/`). Absent, the suite's replay of them is
 *   skipped, as every large-corpus test is; CI's `check` jobs pass it.
 */
internal object Emudhra {
    /** The suite's clock: 2026-12-08T00:00:00Z, inside every recording's window (the CRLSet's `NotAfter` included). */
    const val NOW: Long = 1_796_688_000_000

    /** The six leaves that are not strict DER: `notBefore` in year 0000 or 0001, and a UTCTime 1950 (B91, B139). */
    val NOT_DER_LEAVES: List<String> =
        listOf(
            "03ab80665f66763cd6a8566237ebecf0b8f40ef95da81910df9652f60225fe71",
            "34182aa0b0ffd2e04c7d8e2d162284841a91e1b45986a0d1ad2f54f6ca9fad12",
            "a9975d64c91d286c312c290a0b5aa16035de5ddbf41bc1b2ce758214b2f4ee28",
            "ea761b24c854d68fff4b5cc00cb31c26fa42e4bacdaa37ef4e2d57e952bd7439",
            "93bc17bfd4da6c97c6aabf008929382300c388c395a0a9de85601ee3f33a8a11",
            "eb473e319208f6367c6ef80c841fe783ab90e9c1182928273b7620d72749b497",
        )

    /** The two strict-DER leaves that fail K8: nameConstraints in the leaf, and a URI-only subjectAltName (B139). */
    val K8_LEAVES: List<String> =
        listOf(
            "2c8fa0897f5bc8d074cf14092ef11a74753529dd2790a921d2b05ea3c4b394c4",
            "b6d56ade985a6a8b809120bdf6116fffdcd7a9376af2eee7fef2d551372d8be3",
        )

    /** "EM DV TLS CA - G3B" under "emSign Root TLS CA - G3" (CCADB, revoked). */
    const val G3B_EMSIGN: String = "42c4accd12c4f59597925e1a08a7a90102608543809308d50ec427e118ba1493"

    /** "EM DV TLS CA - G3B" under "AAA Certificate Services" (CCADB, revoked). */
    const val G3B_AAA: String = "45a883f349aedfd5f3a649b5498ffb121712ba8b448f3f2a91dbc5a766fcddbe"

    const val EMSIGN_ROOT: String = "7dd78d5f4f13459a83dff9abbba62edbaf6f2d102bf257fd712f4d9f2746ed8d"
    const val AAA_ROOT: String = "d7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4"

    /** G3B's SPKI SHA-256, which both its certificates share. */
    const val G3B_SPKI: String = "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105"

    /**
     * The six intermediates the bug-2083382 records list, each by subject and key and, for its "emSign Root TLS CA -
     * G3" certificate, by issuer and serial: the common name, that certificate's serial INTEGER content as OneCRL
     * holds it, and its CCADB SHA-256.
     */
    val LISTED: List<Listed> =
        listOf(
            Listed("EM DV TLS CA - G3B", "00a4aee678f23362b4c0e460b772f214", G3B_EMSIGN),
            Listed(
                "EM OV TLS CA - G3B",
                "6cada367fb1c100088120ea202d568",
                "98b896625c0c230adeec3eb2cf6aad5001ecf9156a68644e82374ce5833bc25b",
            ),
            Listed(
                "EM EV TLS CA - G3B",
                "00c7c41efe92d825f05eae841a4a82c1",
                "e7568fe6e12331f4fd7de61da4c7559d0f8eb192a218d4741a3ba75184333838",
            ),
            Listed(
                "EM DV TLS CA - G3C",
                "588b2e3c2bb8cda13e1a1209254321",
                "0164d7ceae5bb909c272af151ff44b1177ae9b47d9424b94f1d9558c30934d19",
            ),
            Listed(
                "EM OV TLS CA - G3C",
                "296926c227a3a1526392b19482a504",
                "cb6e15165ac802e9b3f993f16c25d41f4e81c21ebde71ae1b012ac00bf9c7c3f",
            ),
            Listed(
                "EM EV TLS CA - G3C",
                "008009928a64107601af05fa2f19f109",
                "432ec25f0d28de9006d97bf752f17bbb2cd41f669933fcb072d9a1148d0261f3",
            ),
        )

    class Listed(
        val commonName: String,
        val serialHex: String,
        val ccadbSha256: String,
    )

    /** The bug the eMudhra records cite. */
    const val BUG: String = "show_bug.cgi?id=2083382"

    val large: File? = System.getProperty("revokt.corpus")?.takeIf { it.isNotEmpty() }?.let(::File)

    private fun committed(property: String): File =
        File(checkNotNull(System.getProperty(property)) { "$property not set" })

    fun x509(der: ByteArray): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate

    fun sha256(bytes: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(bytes))

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    fun unhex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    /** The CT seed leaf [sha256] (`ct-seed/logs/<first digit>.tsv.gz`: the hash, then its DER in base64 last). */
    fun leaf(
        corpus: File,
        sha256: String,
    ): X509Certificate {
        val shard = File(corpus, "ct-seed/logs/${sha256[0]}.tsv.gz")
        val line =
            GZIPInputStream(shard.inputStream()).bufferedReader().useLines { lines ->
                lines.firstOrNull { it.startsWith("$sha256\t") }
            }
        val der = Base64.getDecoder().decode(checkNotNull(line) { "$sha256 is not in $shard" }.substringAfterLast('\t'))
        check(sha256(der) == sha256) { "$sha256's bytes" }
        return x509(der)
    }

    /** The CCADB certificates [sha256s] from the `AllCertificatePEMsCSVFormat` exports (fingerprint, then PEM). */
    fun ccadb(
        corpus: File,
        sha256s: List<String>,
    ): Map<String, X509Certificate> {
        val wanted = sha256s.toMutableSet()
        val found = HashMap<String, X509Certificate>()
        val files = File(corpus, "issuer/ccadb-all/pems").listFiles { f -> f.name.endsWith(".csv") }.orEmpty().sorted()
        for (file in files) {
            if (wanted.isEmpty()) break
            val text = file.readText(Charsets.ISO_8859_1)
            for (sha in wanted.toList()) {
                val at = text.indexOf("\"${sha.uppercase()}\",\"")
                if (at < 0) continue
                val start = text.indexOf(BEGIN, at)
                val end = text.indexOf(END, start) + END.length
                val der = pem(text.substring(start, end))
                check(sha256(der) == sha) { "$sha's PEM in $file" }
                found[sha] = x509(der)
                wanted -= sha
            }
        }
        check(wanted.isEmpty()) { "not in the CCADB exports: $wanted" }
        return found
    }

    /**
     * The intermediates collection as recorded on 2026-10-23 (`issuer/mozilla-intermediates`): its changeset's
     * `timestamp`, the generation id, and each record's attachment as served, from the attachments bundle.
     */
    fun preload(corpus: File): Pair<String, List<ByteArray>> {
        val dir = File(corpus, "issuer/mozilla-intermediates")
        val changeset = Json.parse(File(dir, "changeset.json").readBytes(), Long.MAX_VALUE) as JsonObject
        val timestamp = checkNotNull((changeset["timestamp"] as JsonInteger).toLongOrNull())
        val bodies = ArrayList<ByteArray>()
        ZipInputStream(File(dir, "security-state--intermediates.zip").inputStream()).use { zip ->
            generateSequence { zip.nextEntry }.filterNot { it.name.endsWith(".meta.json") }.forEach { _ ->
                bodies += zip.readBytes()
            }
        }
        return "$timestamp" to bodies
    }

    /** One PEM `CERTIFICATE` block's DER (a space after the `BEGIN` line, as three recorded attachments have, is fine). */
    fun pem(text: String): ByteArray =
        Base64.getMimeDecoder().decode(text.substringAfter(BEGIN).substringBefore(END).filterNot { it.isWhitespace() })

    /** The committed OneCRL list (`onecrl-cac25a6.json`): its `timestamp`, every record, and the bug-2083382 ones. */
    class OneCrl(
        val timestamp: Long,
        val records: List<JsonObject>,
    ) {
        val emudhra: List<JsonObject> = records.filter { BUG in CanonicalJson.write(it).decodeToString() }

        /** The set every record gives, as an install builds it. */
        val set: OneCrlSet
            get() =
                when (val read = OneCrlRecords.read(records)) {
                    is OneCrlRecords.Read.Entries -> {
                        read.set
                    }

                    is OneCrlRecords.Read.Rejected -> {
                        error(
                            "the committed OneCRL list fails the schema: ${read.detail}",
                        )
                    }
                }

        /** A record's `id`. */
        fun id(record: JsonObject): String = (record["id"] as JsonString).value

        /** A record's base64 member [key] as hex, null when absent. */
        fun hex(
            record: JsonObject,
            key: String,
        ): String? = bytes(record, key)?.let(Emudhra::hex)

        /** A record's base64 member [key] as bytes. */
        fun bytes(
            record: JsonObject,
            key: String,
        ): ByteArray? = (record[key] as? JsonString)?.value?.let { Base64.getDecoder().decode(it) }
    }

    val oneCrl: OneCrl by lazy {
        val dump = Json.parse(File(committed("revokt.onecrlCorpus"), "onecrl-cac25a6.json").readBytes()) as JsonObject
        OneCrl(
            checkNotNull((dump["timestamp"] as JsonInteger).toLongOrNull()),
            (dump["data"] as JsonArray).items.map { it as JsonObject },
        )
    }

    /** The committed production CRX, verified under its cohort's default pins and parsed as a sync reads it. */
    val crlSet: CrlSetGeneration by lazy {
        val crx = File(committed("revokt.crlsetCorpus"), "android-low-memory-10970.crx3").readBytes()
        val store =
            CrlSetStore(
                InMemoryStorage(),
                ChromeCrlSet.ANDROID_LOW_MEMORY,
                JcaSignatureVerifier(),
                CrxArchive.MAX_CRX_BYTES,
            )
        when (val read = store.read(crx)) {
            is CrlSetRead.Read -> CrlSetGeneration(sha256(crx), read.version, read.file)
            is CrlSetRead.Failed -> error("the committed CRX does not read: $read")
        }
    }

    /**
     * The bundled denylist's `denylist.json` over Chromium's `kSPKIBlockList` at `87c0b533` (its first array, before
     * `kKnownInterceptionList`), each row's 32 bytes: the entries of that input, sorted as the file requires.
     */
    val denylist: ByteArray by lazy {
        val inc =
            File(
                committed("revokt.denylistCorpus"),
                "chromium-87c0b533/cert_verify_proc_blocklist.inc",
            ).readText()
        val block = inc.substringBefore("kKnownInterceptionList")
        val bytes = Regex("0x([0-9a-fA-F]{2})").findAll(block).map { it.groupValues[1].lowercase() }.toList()
        check(bytes.size % 32 == 0 && bytes.isNotEmpty()) { "kSPKIBlockList is not whole SHA-256 rows" }
        val entries = bytes.chunked(32).map { it.joinToString("") }.toSortedSet()
        (
            """{"denylistFormat":1,"date":"2026.12.07","inputs":[],"spkiSha256":""" +
                entries.joinToString(",", "[", "]") { "\"$it\"" } + "}"
        ).encodeToByteArray()
    }

    private const val BEGIN = "-----BEGIN CERTIFICATE-----"
    private const val END = "-----END CERTIFICATE-----"
}

/**
 * The suite's stand-ins (intermediates.md "The eMudhra suite": "a stand-in CA named like each listed intermediate signs
 * fixture leaves under a fixture root with a fixture key; no key is recovered or used from the incident"): fresh P-256
 * keys, names given as DER bytes so a stand-in carries a recorded name byte for byte, valid 30 days either side of
 * [Emudhra.NOW].
 */
internal object StandIns {
    private const val DAY_MILLIS = 86_400_000L
    private val serials = AtomicInteger(1)

    class Ca(
        val keys: KeyPair,
        val certificate: X509Certificate,
    ) {
        val subject: ByteArray get() = certificate.subjectX500Principal.encoded
    }

    /** A self-signed root named [name]. */
    fun root(name: ByteArray): Ca {
        val keys = ecKeys()
        return Ca(keys, certificate(keys.public.encoded, name, keys.private, name, serial(), ca = true, dns = null))
    }

    /** An intermediate named [name] with the serial INTEGER content [serial] and [keys], issued by [issuer]. */
    fun intermediate(
        name: ByteArray,
        issuer: Ca,
        serial: ByteArray = serial(),
        keys: KeyPair = ecKeys(),
    ): Ca = Ca(keys, certificate(keys.public.encoded, name, issuer.keys.private, issuer.subject, serial, true, null))

    /** A keyable leaf for [dns] issued by [issuer] (§9.2: v3, a dNSName, not a CA, digitalSignature, serverAuth). */
    fun leaf(
        issuer: Ca,
        dns: String,
    ): X509Certificate =
        certificate(ecKeys().public.encoded, Der.name(dns), issuer.keys.private, issuer.subject, serial(), false, dns)

    /** A one-RDN name, CN=[cn]. */
    fun name(cn: String): ByteArray = Der.name(cn)

    private fun serial(): ByteArray = BigInteger.valueOf(0x5EED0000L + serials.getAndIncrement()).toByteArray()

    private fun ecKeys(): KeyPair =
        KeyPairGenerator
            .getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()

    @Suppress("LongParameterList") // The TBSCertificate's fields.
    private fun certificate(
        spki: ByteArray,
        subject: ByteArray,
        issuerKey: PrivateKey,
        issuer: ByteArray,
        serial: ByteArray,
        ca: Boolean,
        dns: String?,
    ): X509Certificate {
        val ecdsaSha256 = Der.seq(Der.oid("1.2.840.10045.4.3.2"))
        val extensions =
            if (ca) {
                listOf(
                    Der.extension("2.5.29.19", critical = true, Der.seq(Der.tlv(0x01, byteArrayOf(-1)))),
                    // keyCertSign and cRLSign
                    Der.extension("2.5.29.15", critical = true, Der.tlv(0x03, byteArrayOf(1, 0x06))),
                )
            } else {
                listOf(
                    // digitalSignature
                    Der.extension("2.5.29.15", critical = true, Der.tlv(0x03, byteArrayOf(7, 0x80.toByte()))),
                    Der.extension("2.5.29.37", critical = false, Der.seq(Der.oid("1.3.6.1.5.5.7.3.1"))),
                    Der.extension(
                        "2.5.29.17",
                        critical = false,
                        Der.seq(Der.tlv(0x82, requireNotNull(dns).encodeToByteArray())),
                    ),
                )
            }
        val tbs =
            Der.seq(
                Der.tlv(0xA0, Der.tlv(0x02, byteArrayOf(2))),
                Der.tlv(0x02, serial),
                ecdsaSha256,
                issuer,
                Der.seq(
                    Der.utcTime(Date(Emudhra.NOW - 30 * DAY_MILLIS)),
                    Der.utcTime(Date(Emudhra.NOW + 30 * DAY_MILLIS)),
                ),
                subject,
                spki,
                Der.tlv(0xA3, Der.seq(*extensions.toTypedArray())),
            )
        val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(issuerKey) }
        signature.update(tbs)
        return Emudhra.x509(Der.seq(tbs, ecdsaSha256, Der.tlv(0x03, byteArrayOf(0) + signature.sign())))
    }

    /** Just enough DER for the certificates above. */
    private object Der {
        fun tlv(
            tag: Int,
            vararg content: ByteArray,
        ): ByteArray {
            val body = ByteArrayOutputStream().apply { content.forEach { write(it) } }.toByteArray()
            return byteArrayOf(tag.toByte()) + length(body.size) + body
        }

        fun seq(vararg parts: ByteArray): ByteArray = tlv(0x30, *parts)

        fun oid(dotted: String): ByteArray {
            val arcs = dotted.split('.').map { it.toLong() }
            val out = ByteArrayOutputStream()
            out.write((arcs[0] * 40 + arcs[1]).toInt())
            for (arc in arcs.drop(2)) {
                val groups = ArrayList<Int>()
                var v = arc
                do {
                    groups.add((v and 0x7F).toInt())
                    v = v shr 7
                } while (v > 0)
                for (i in groups.indices.reversed()) out.write(if (i > 0) groups[i] or 0x80 else groups[i])
            }
            return tlv(0x06, out.toByteArray())
        }

        fun name(cn: String): ByteArray = seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, cn.encodeToByteArray()))))

        fun utcTime(date: Date): ByteArray {
            val format = SimpleDateFormat("yyMMddHHmmss'Z'").apply { timeZone = TimeZone.getTimeZone("UTC") }
            return tlv(0x17, format.format(date).encodeToByteArray())
        }

        fun extension(
            oid: String,
            critical: Boolean,
            value: ByteArray,
        ): ByteArray =
            if (critical) {
                seq(oid(oid), tlv(0x01, byteArrayOf(-1)), tlv(0x04, value))
            } else {
                seq(oid(oid), tlv(0x04, value))
            }

        private fun length(n: Int): ByteArray =
            when {
                n < 0x80 -> byteArrayOf(n.toByte())
                n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
                else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
            }
    }
}

/**
 * A plain delegate (no step 4: `verifiedChain` is null, as Android's binding answers for a delegate
 * `X509TrustManagerExtensions` refuses, spec §5.2) whose platform accepts every chain, standing in for a platform that
 * accepts what revokt's walker cannot complete (Conscrypt's intermediate index, §10 residuals 6 and 19). Its anchors
 * are [anchors]; the fallback is the real PKIX builder.
 */
internal class AcceptingPlainTrust(
    private val anchors: List<X509Certificate>,
) : PlatformTrust {
    private val delegate = Accepting(anchors)
    private val fallback = PkixPathBuilderFallback()

    override fun defaultDelegate(): X509TrustManager = delegate

    override fun requiresExtendedDelegate(): Boolean = true

    override fun verifiedChain(
        delegate: X509TrustManager,
        chain: Array<X509Certificate>,
        host: String?,
    ): List<X509Certificate>? = null

    override fun cleanedChain(
        delegate: X509TrustManager,
        chain: Array<X509Certificate>,
        host: String?,
    ): List<X509Certificate> = chain.toList()

    override fun isSameTrustConfiguration(
        delegate: X509TrustManager,
        hostname1: String?,
        hostname2: String?,
    ): Boolean = false

    override fun pathBuilder(): PathBuilderFallback = fallback

    override fun anchors(delegate: X509TrustManager): List<X509Certificate> = anchors

    /** Accepts every chain at every overload; its accepted issuers are the anchors. */
    private class Accepting(
        private val anchors: List<X509Certificate>,
    ) : X509ExtendedTrustManager() {
        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = Unit

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = Unit

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = Unit

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = Unit

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = Unit

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = Unit

        override fun getAcceptedIssuers(): Array<X509Certificate> = anchors.toTypedArray()
    }
}

/** A generation [id] answering [answer] to every query, with no coverage end. */
internal fun answeringHandle(
    id: String,
    answer: () -> CrliteQueryResult,
): CrliteHandle =
    CrliteHandle.of(
        object : PreparedGeneration {
            override val generationId: String = id

            override val coverageEndMillis: Long? = null

            override fun query(q: CrliteQuery): CrliteQueryResult = answer()

            override fun close() = Unit
        },
    )

/** An engine answering [answer] for every key, counting its queries: CRLite data with no data rule firing. */
internal class AnsweringEngine(
    @Volatile var answer: CrliteQueryResult = CrliteQueryResult.NOT_REVOKED,
) : RevocationEngine {
    val queries = AtomicInteger()

    override val formats: Set<FilterFormat> = setOf(FilterFormat.V3, FilterFormat.V4)

    override fun prepare(generation: GenerationFiles): PreparedGeneration = error("not used")

    /** A generation [id] of this engine, as the `CRLITE` entry of a snapshot holds it. */
    fun handle(id: String): CrliteHandle =
        answeringHandle(id) {
            queries.incrementAndGet()
            answer
        }

    override fun close() = Unit
}

/** Runs [block] with a thread context class loader serving [bytes] as `/revokt/denylist.json`, as a bundled jar does. */
internal fun <T> withBundledDenylist(
    bytes: ByteArray,
    block: () -> T,
): T = withBundled(DENYLIST_RESOURCE, bytes, block)

/** Runs [block] with a thread context class loader that serves [bytes] as [resource] and nothing else. */
internal fun <T> withBundled(
    resource: String,
    bytes: ByteArray,
    block: () -> T,
): T {
    val dir = Files.createTempDirectory("revokt-533-denylist")
    val thread = Thread.currentThread()
    val previous = thread.contextClassLoader
    try {
        val file = dir.resolve(resource)
        Files.createDirectories(file.parent)
        Files.write(file, bytes)
        thread.contextClassLoader = ResourceLoader(dir, resource)
        return block()
    } finally {
        thread.contextClassLoader = previous
        dir.toFile().deleteRecursively()
    }
}

private class ResourceLoader(
    private val dir: Path,
    private val resource: String,
) : ClassLoader(null) {
    // A file URL, never a network one.
    override fun findResource(name: String) =
        dir
            .resolve(name)
            .takeIf { name == resource }
            ?.toUri()
            ?.toURL()
}

private const val DENYLIST_RESOURCE = "revokt/denylist.json"
