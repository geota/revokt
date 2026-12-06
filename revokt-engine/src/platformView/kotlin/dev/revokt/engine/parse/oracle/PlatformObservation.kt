// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.oracle

import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import java.io.ByteArrayInputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

/**
 * One replay input as a platform `CertificateFactory` saw it (spec §9.2, test-plan.md `CertificateFactoryReplayTest`,
 * #386): what the instrumented tier records on each emulator image, and the JVM replay reads back as that image's
 * oracle 2 (`RecordedOracle`), so D1, D2, D3 and the records run over the image's view on every PR.
 *
 * [crash] names the exception class of a crash; an accepted input carries [accepted].
 */
internal class PlatformObservation(
    val name: String,
    val sha256: String,
    val outcome: Outcome,
    val crash: String? = null,
    val accepted: Accepted? = null,
) {
    enum class Outcome(
        val code: String,
    ) {
        ACCEPT("A"),
        REJECT("R"),
        CRASH("C"),
    }

    /**
     * What `PlatformReplay` takes from a live `X509Certificate`, recorded only where it differs from revokt's parse of
     * the bytes read, as `PlatformReplay.PlatformView` keeps it: [read] is `getEncoded()` where it differs from the
     * input (null: the input itself); [parse] is revokt's outcome on the bytes read (`P <SHA-256 of Cert.tbs>` or
     * `F <reason>`), which the JVM replay requires its own parse to reproduce; where revokt parses, [tbs] is
     * `getTBSCertificate()` where it differs from `Cert.tbs`, [publicKey] `getPublicKey().getEncoded()` where it differs
     * from `rawSpki`, and [fields] the normalised Java fields that differ or whose getter threw ([JavaFields]);
     * [notBefore] and [notAfter] are the platform's validity in epoch milliseconds, null where the getter threw.
     */
    class Accepted(
        val read: ByteArray?,
        val parse: String,
        val tbs: ByteArray?,
        val publicKey: ByteArray?,
        val notBefore: Long?,
        val notAfter: Long?,
        val fields: List<JavaFields.Field>,
    )

    /** One line of a recording: tab-separated, binary fields in base64, `-` for none. */
    fun encode(): String {
        val head = listOf(INPUT, name, sha256, outcome.code)
        val tail =
            when (outcome) {
                Outcome.REJECT -> {
                    emptyList()
                }

                Outcome.CRASH -> {
                    listOf(crash ?: NONE)
                }

                Outcome.ACCEPT -> {
                    val a = checkNotNull(accepted) { "$name: accepted without its view" }
                    listOf(
                        b64(a.read),
                        a.parse,
                        b64(a.tbs),
                        b64(a.publicKey),
                        a.notBefore?.toString() ?: THREW,
                        a.notAfter?.toString() ?: THREW,
                        if (a.fields.isEmpty()) NONE else a.fields.joinToString(",") { encodeField(it) },
                    )
                }
            }
        return (head + tail).joinToString("\t")
    }

    companion object {
        /** The record type of an observation line. */
        const val INPUT = "I"

        private const val NONE = "-"
        private const val THREW = "!"

        /** revokt's outcome on [parse] as an observation records it. */
        fun summary(parse: CertificateParse): String =
            when (parse) {
                is CertificateParse.Parsed -> "P ${JavaFields.sha(parse.certificate.tbsBytes)}"
                is CertificateParse.Failed -> "F ${parse.reason.name}"
            }

        /**
         * [factory]'s view of the input [der] named [name]: a `CertificateException` is a reject and any other exception
         * a crash, as `PlatformOracle.run` classes them; an accepted input is compared with revokt's parse of
         * `getEncoded()` exactly as `PlatformReplay.PlatformView.of` compares it, with [ocspNoCheckEmpty] as the oracle
         * has it (false for Conscrypt).
         */
        @Suppress("TooGenericExceptionCaught") // §9.2: every exception other than CertificateException is a Crash
        fun observe(
            name: String,
            der: ByteArray,
            factory: CertificateFactory,
            ocspNoCheckEmpty: Boolean = false,
        ): PlatformObservation {
            require(name.none { it == '\t' || it == '\n' }) { "$name: a name with a tab or a newline" }
            val sha = JavaFields.sha(der)
            val x509 =
                try {
                    factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
                } catch (_: CertificateException) {
                    return PlatformObservation(name, sha, Outcome.REJECT)
                } catch (e: Exception) {
                    return PlatformObservation(name, sha, Outcome.CRASH, crash = e.javaClass.name)
                }
            val encoded = x509.encoded
            val parse = CertificateParser.parse(encoded)
            val c = (parse as? CertificateParse.Parsed)?.certificate
            // Where revokt does not parse, nothing is compared: the TBS and key getters are not called (PlatformView.of).
            val tbs = c?.let { x509.tbsCertificate }
            val key =
                try {
                    c?.let { x509.publicKey.encoded }
                } catch (_: RuntimeException) {
                    null
                }
            val notBefore =
                try {
                    x509.notBefore.time
                } catch (_: RuntimeException) {
                    null
                }
            val notAfter =
                try {
                    x509.notAfter.time
                } catch (_: RuntimeException) {
                    null
                }
            val accepted =
                Accepted(
                    read = encoded.takeUnless { it.contentEquals(der) },
                    parse = summary(parse),
                    tbs = tbs?.takeUnless { it.contentEquals(c.tbsBytes) },
                    publicKey = key?.takeUnless { it.contentEquals(c?.rawSpki()) },
                    notBefore = notBefore,
                    notAfter = notAfter,
                    fields =
                        c
                            ?.let { JavaFields.compare(x509, it, ocspNoCheckEmpty) }
                            .orEmpty()
                            .filter { it.mismatch != null },
                )
            return PlatformObservation(name, sha, Outcome.ACCEPT, accepted = accepted)
        }

        /** The observation [line] encodes. */
        fun decode(line: String): PlatformObservation {
            val f = line.split('\t')
            require(f.size >= 4 && f[0] == INPUT) { "not an observation line: $line" }
            val outcome = Outcome.entries.firstOrNull { it.code == f[3] } ?: error("unknown outcome in $line")
            val expected =
                when (outcome) {
                    Outcome.REJECT -> 4
                    Outcome.CRASH -> 5
                    Outcome.ACCEPT -> 11
                }
            require(f.size == expected) { "${f[1]}: $expected fields expected, ${f.size} found" }
            if (outcome != Outcome.ACCEPT) {
                return PlatformObservation(f[1], f[2], outcome, crash = f.getOrNull(4))
            }
            val accepted =
                Accepted(
                    read = unb64(f[4]),
                    parse = f[5],
                    tbs = unb64(f[6]),
                    publicKey = unb64(f[7]),
                    notBefore = f[8].takeUnless { it == THREW }?.toLong(),
                    notAfter = f[9].takeUnless { it == THREW }?.toLong(),
                    fields = if (f[10] == NONE) emptyList() else f[10].split(',').map(::decodeField),
                )
            return PlatformObservation(f[1], f[2], outcome, accepted = accepted)
        }

        private fun encodeField(f: JavaFields.Field): String {
            val text = Base64.getUrlEncoder().withoutPadding().encodeToString(f.mismatch.orEmpty().toByteArray())
            return "${f.name}=${if (f.unavailable) THREW else ""}$text"
        }

        private fun decodeField(s: String): JavaFields.Field {
            val name = s.substringBefore('=')
            val rest = s.substringAfter('=')
            val unavailable = rest.startsWith(THREW)
            val text = String(Base64.getUrlDecoder().decode(rest.removePrefix(THREW)))
            return JavaFields.Field(name, text, unavailable)
        }

        private fun b64(b: ByteArray?): String = b?.let { Base64.getEncoder().encodeToString(it) } ?: NONE

        private fun unb64(s: String): ByteArray? = if (s == NONE) null else Base64.getDecoder().decode(s)
    }
}

/**
 * One emulator image's recording (spec §9.2, #386): the image's version as the matrix names it (its system-image
 * revision), what the device reported beside it (its build fingerprint, the Conscrypt APEX version and the
 * `CertificateFactory` provider), one [PlatformObservation] per replay input in corpus order, and the SHA-256 of every
 * certificate the device's issuer store reads back (`AndroidCAStore`, through `getEncoded()`), sorted. Committed per
 * image under revokt-engine's `parse/oracle/android/`; the instrumented tier fails until its device reproduces it. The
 * large corpus's recording of an image (#472) is [SHARDS] recordings in revokt-corpus `replay/android/<key>/`, one per
 * first hex digit of the inputs' SHA-256 ([shard]), each without store lines.
 */
internal class PlatformRecording(
    val version: String,
    val fingerprint: String,
    val apex: String,
    val provider: String,
    val observations: List<PlatformObservation>,
    val issuerStore: List<String>,
) {
    /**
     * The recording as committed: comment [header] lines, then `@` fields, `I` observations, `S` store lines and an `E`
     * line with the counts of both, so that a recording cut anywhere fails to decode.
     */
    fun encode(header: List<String> = emptyList()): String =
        buildString {
            append(head(header, version, fingerprint, apex, provider))
            for (o in observations) append(o.encode()).append('\n')
            for (s in issuerStore) append(STORE).append('\t').append(s).append('\n')
            append(end(observations.size, issuerStore.size))
        }

    companion object {
        /** The record type of an issuer-store line. */
        const val STORE = "S"

        /** The shards of a large-corpus recording (#472), `<0-f>.tsv.gz` by the first hex digit of each input's SHA-256. */
        const val SHARDS = 16

        /** The shard of the input whose SHA-256 is [sha256]: its first hex digit, as the large corpus's goldens shard. */
        fun shard(sha256: String): Int = Character.digit(sha256[0], SHARDS)

        /**
         * The head [encode] writes before the observations: the comment [header] lines, then the `@` fields. A writer that
         * streams a recording (the large corpus's shards on the device, #472) writes this, each observation's line, then
         * [end].
         */
        fun head(
            header: List<String>,
            version: String,
            fingerprint: String,
            apex: String,
            provider: String,
        ): String =
            buildString {
                for (h in header) append("# ").append(h).append('\n')
                append("@version\t").append(version).append('\n')
                append("@fingerprint\t").append(fingerprint).append('\n')
                append("@apex\t").append(apex).append('\n')
                append("@provider\t").append(provider).append('\n')
            }

        /** The last line [encode] writes, with the counts of the [observations] and [store] lines before it. */
        fun end(
            observations: Int,
            store: Int,
        ): String = "$END\t$observations\t$store\n"

        /** The record type of the last line: `E <observations> <store lines>`. */
        const val END = "E"

        /** The `@` fields a recording has, each exactly once. */
        private val FIELDS = listOf("version", "fingerprint", "apex", "provider")

        /** A store line's value: a SHA-256 in lower-case hex. */
        private val SHA256 = Regex("[0-9a-f]{64}")

        /**
         * The recording [text] encodes. An unknown line, an unknown, repeated or missing `@` field, a store value that is
         * not a SHA-256, or a missing, miscounted or non-final `E` line fails.
         */
        fun decode(text: String): PlatformRecording {
            val fields = HashMap<String, String>()
            val observations = ArrayList<PlatformObservation>()
            val store = ArrayList<String>()
            var end: String? = null
            for (line in text.lineSequence().filterNot { it.isBlank() || it.startsWith("#") }) {
                check(end == null) { "a line after the E line: $line" }
                val type = line.substringBefore('\t')
                when {
                    line.startsWith("@") -> {
                        val name = type.substring(1)
                        require(name in FIELDS) { "an unknown recording field @$name" }
                        require(fields.put(name, line.substringAfter('\t')) == null) { "@$name twice" }
                    }

                    type == PlatformObservation.INPUT -> {
                        observations += PlatformObservation.decode(line)
                    }

                    type == STORE -> {
                        val value = line.substringAfter('\t')
                        require(SHA256.matches(value)) { "a store line that is not a SHA-256: $line" }
                        store += value
                    }

                    type == END -> {
                        end = line
                    }

                    else -> {
                        error("not a recording line: $line")
                    }
                }
            }
            val counts = "$END\t${observations.size}\t${store.size}"
            check(end == counts) { "the recording ends with ${end ?: "no E line"}, not $counts: it is cut or edited" }

            fun field(name: String) = checkNotNull(fields[name]) { "a recording without @$name" }
            return PlatformRecording(
                field("version"),
                field("fingerprint"),
                field("apex"),
                field("provider"),
                observations,
                store,
            )
        }
    }
}
