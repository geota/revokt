// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import dev.revokt.KeyAlgorithm
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.parse.Oid
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.walker.PathMatchCertificate
import okio.ByteString
import okio.ByteString.Companion.decodeBase64
import okio.ByteString.Companion.toByteString
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/** Logs with invented keys and operators, SCTs that name them, and a verifier that answers what an SCT's signature says. */
internal object SctFixtures {
    const val NOW: Long = 1_800_000_000_000
    const val DAY: Long = 24L * 60 * 60 * 1_000

    /** What [Scripted] answers for a signature that starts with the ordinal. */
    enum class Sig { VERIFIED, INVALID, UNSUPPORTED, THROWS }

    enum class Log(
        val operator: String,
        val tiled: Boolean = false,
        val p256: Boolean = true,
        val listed: Boolean = true,
    ) {
        A1("Operator A"),
        A2("Operator A"),
        A3("Operator A", tiled = true),
        B1("Operator B"),
        B2("Operator B", tiled = true),
        ODD_KEY("Operator C", p256 = false),
        ODD_TILED("Operator C", tiled = true, p256 = false),
        UNKNOWN("Operator D", listed = false),
        ;

        val spki: ByteString = "an invented key of $name".encodeToByteArray().toByteString()
        val id: ByteString = spki.sha256()
    }

    val logs: Map<Log, CtLog> =
        Log.entries.filter { it.listed }.associateWith { CtLog(it.spki, it.operator, it.tiled, it.p256) }

    val list = CtLogList(logs.entries.associate { (log, listed) -> log.id to listed })

    val LEAF_INDEX: ByteArray = TestDer.bytes(0, 0, 5, 0, 0, 0, 0, 7)

    /** An SCT of [log] that is good when [sig] is `VERIFIED`; [nonce] tells it from another of the same log. */
    fun sct(
        log: Log,
        sig: Sig = Sig.VERIFIED,
        nonce: Int = 0,
        timestamp: Long = NOW,
        leafIndex: Boolean = log.tiled,
        algorithms: ByteArray = TestDer.bytes(4, 3),
        version: Int = 0,
    ): ByteArray =
        TestSct.item(
            version = version,
            timestamp = timestamp,
            extensions = if (leafIndex) LEAF_INDEX else ByteArray(0),
            signature = TestDer.bytes(sig.ordinal, nonce shr 8, nonce and 0xff),
            logId = log.id.toByteArray(),
            algorithms = algorithms,
        )

    /** The DER `Validity` of a certificate valid from [from] until [until], in seconds. */
    fun validity(
        from: Long,
        until: Long,
    ): ByteArray = TestDer.seq(time(from), time(until))

    private fun time(seconds: Long): ByteArray =
        TestDer.tlv(
            0x18,
            TestDer.ascii(
                DateTimeFormatter
                    .ofPattern("yyyyMMddHHmmss'Z'")
                    .withZone(ZoneOffset.UTC)
                    .format(Instant.ofEpochSecond(seconds)),
            ),
        )

    /** A leaf valid for [days] days that embeds [scts]; no SCT-list extension when null. */
    fun leaf(
        scts: List<ByteArray>?,
        days: Int = 90,
        validity: ByteArray = validity(NOW / 1_000, NOW / 1_000 + days * DAY / 1_000),
    ): ParsedCertificate {
        val other = TestDer.extension(Oid.SUBJECT_KEY_IDENTIFIER, TestDer.tlv(0x04, TestDer.bytes(1, 2, 3, 4)))
        val list = scts?.let { TestSct.extension(TestDer.tlv(0x04, TestSct.list(*it.toTypedArray()))) }
        return TestSct.parsed(TestCert(validity = validity, extensions = listOfNotNull(other, list)).der)
    }

    /** The digest that binds signature answers to this leaf. */
    fun ParsedCertificate.sha256(): ByteString = der.toByteString().sha256()

    /** A certificate of a path of which only the key hash is read. */
    class OnPath(
        override val spkiHash: ByteString,
    ) : PathMatchCertificate {
        override val bytesHash: ByteString = spkiHash
        override val subjectRaw = ByteArray(0)
        override val issuerRaw = ByteArray(0)
        override val serial = ByteArray(0)
        override val isMtc = false
        override val isMtcCa = false
        override val algorithm: KeyAlgorithm? = null
        override val rsaBits: Int? = null
        override val notBefore: Long? = null
        override val notAfter: Long? = null
    }

    fun onPath(name: String): OnPath = OnPath(name.encodeToByteArray().toByteString().sha256())

    /** The four real logs of the committed leaves' SCTs, from Mozilla's collection (revokt-corpus `ct-seed/ct-logs.json`). */
    fun realLogs(): CtLogList =
        CtLogList(
            listOf(
                Triple(REAL_XENON, "Google", false),
                Triple(REAL_TUSCOLO, "Geomys", true),
                Triple(REAL_WYVERN, "DigiCert", false),
                Triple(REAL_GOUDA, "IPng Networks", true),
            ).associate { (key, operator, tiled) ->
                val spki = checkNotNull(key.decodeBase64())
                spki.sha256() to CtLog(spki, operator, tiled, p256 = true)
            },
        )

    private const val P256 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"
    private const val REAL_XENON =
        P256 + "5Xd4lXEos5XJpcx6TOgyA5Z7/C4duaTbQ6C9aXL5Rbqaw+mW1XDnDX7JlRUninIwZYZDU9wRRBhJmCVopzwFvw=="
    private const val REAL_TUSCOLO =
        P256 + "aA6P0i7JTsd9XfzF1/76avRWA3XXI4NStsFO/aFtBp6SY7olDEMiPSFSxGzFQjKA1r9vgG/oFQwurlWMy9FQNw=="
    private const val REAL_WYVERN =
        P256 + "astxYj1mntGuyv74k4f+yaIx+ZEzlSJ+iVTYWlw8SpSKJ4TfxYWuBhnETlhpyG/5seJn0mOSnVgXsZ1JRflI7g=="
    private const val REAL_GOUDA =
        P256 + "Oh11B2aRT9BiTqo+6kvQ7cSGf819Ait+jGc6AuHlGUXxWCX1YCQ9OFNnr6MUKStyw4sVin5FCvtbke1mctl3gQ=="

    /** One call of a verifier. */
    class Call(
        val sigAlg: ByteString,
        val spki: ByteString,
        val message: ByteString,
    )

    /** Answers what the first byte of the signature says, and keeps its [calls]. */
    class Scripted : SignatureVerifier {
        val calls = ArrayList<Call>()

        override fun verify(
            sigAlg: ByteArray,
            spki: ByteArray,
            message: ByteArray,
            signature: ByteArray,
        ): VerifyResult {
            calls += Call(sigAlg.toByteString(), spki.toByteString(), message.toByteString())
            return when (Sig.entries[signature[0].toInt()]) {
                Sig.VERIFIED -> VerifyResult.VERIFIED
                Sig.INVALID -> VerifyResult.INVALID
                Sig.UNSUPPORTED -> VerifyResult.UNSUPPORTED
                Sig.THROWS -> error("scripted")
            }
        }

        override fun unsupportedOids(): Set<String> = emptySet()
    }
}
