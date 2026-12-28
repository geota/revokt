// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 cannot read the 2.4 stdlib's metadata and reports the code after a call returning Nothing as unreachable
// (as in revokt-engine's SeedJob); kotlinc's own check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.denylist

import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.walker.MatchKeys
import java.time.DateTimeException
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.format.ResolverStyle

/**
 * NSS's root list (onecrl.md §3 "The distrust dates"), read from `mozilla/nss` on GitHub: `master`'s commit as git's
 * own protocol advertises it, then `certdata.txt` and `COPYING` at that commit, so both name one tree.
 */
internal object Nss {
    const val NAME = "nss"
    const val REFS_URL = "https://github.com/mozilla/nss/info/refs?service=git-upload-pack"
    const val CERTDATA = "lib/ckfw/builtins/certdata.txt"
    const val COPYING = "COPYING"

    /** One ref of the advertisement: its pkt-line length, the commit and the name. */
    private val MASTER = Regex("""[0-9a-f]{4}([0-9a-f]{40}) refs/heads/master""")

    /** A file at [commit]. */
    fun fileUrl(
        commit: String,
        path: String,
    ): String = "https://raw.githubusercontent.com/mozilla/nss/$commit/$path"

    /** The commit the advertisement [body] names for `master`. */
    fun commit(body: ByteArray): String =
        String(body, Charsets.ISO_8859_1)
            .split('\n')
            .mapNotNull { MASTER.matchEntire(it)?.groupValues?.get(1) }
            .singleOrNull()
            ?: fail("NSS's refs do not name one commit for master")

    /**
     * A root of `certdata.txt`: the SHA-256 of its SubjectPublicKeyInfo, the last second a server certificate under it
     * is trusted for ([after], null for no date), and whether NSS trusts it to issue server certificates at all.
     */
    data class Root(
        val spkiSha256: String,
        val after: Long?,
        val serverTrust: Boolean,
    )

    /**
     * Every root of [certdata] in file order, by a strict reading of today's shape: `CertData` gives the objects, each
     * certificate has one trust object, by issuer and serial number, and is one the engine's parser reads. Anything
     * else fails the job.
     */
    fun roots(certdata: ByteArray): List<Root> {
        val objects = CertData.objects(certdata)
        val trust = HashMap<Pair<String, String>, Boolean>()
        for (o in objects.filter { it.type == CertData.TRUST }) {
            val server = o.text("CKA_TRUST_SERVER_AUTH") == "CKT_NSS_TRUSTED_DELEGATOR"
            if (trust.put(o.identity(), server) != null) fail("$CERTDATA: line ${o.line}: a second trust object")
        }
        val roots =
            objects.filter { it.type == CertData.CERTIFICATE }.map { o ->
                val server = trust.remove(o.identity()) ?: fail("$CERTDATA: line ${o.line}: no trust object of its own")
                Root(key(o), date(o), server)
            }
        if (roots.isEmpty()) fail("$CERTDATA holds no certificate")
        if (trust.isNotEmpty()) fail("$CERTDATA holds ${trust.size} trust objects with no certificate")
        return roots
    }

    private fun CertData.Object.identity() = bytes("CKA_ISSUER").hex() to bytes("CKA_SERIAL_NUMBER").hex()

    private fun key(o: CertData.Object): String {
        val parsed = CertificateParser.parse(o.bytes("CKA_VALUE")) as? CertificateParse.Parsed
        if (parsed == null) fail("$CERTDATA: line ${o.line}: a certificate that cannot be read")
        return MatchKeys.of(parsed.certificate).spkiHash.hex()
    }

    /**
     * `CKA_NSS_SERVER_DISTRUST_AFTER`: `CK_BBOOL CK_FALSE`, or no such attribute (NSS reads both as no date), or 13 bytes
     * `YYMMDDHHMMSSZ` of the years 2000 to 2049.
     */
    private fun date(o: CertData.Object): Long? {
        val value = o.attributes[SERVER_DATE] ?: return null
        if (value.octal == null) {
            if (value.text != "CK_FALSE") fail("$CERTDATA: line ${o.line}: a server distrust date of ${value.text}")
            return null
        }
        val text = String(value.octal, Charsets.ISO_8859_1)
        if (!TIME.matches(text)) fail("$CERTDATA: line ${o.line}: a server distrust date that is not YYMMDDHHMMSSZ")
        return try {
            LocalDateTime.parse("20" + text.dropLast(1), CLOCK).toEpochSecond(ZoneOffset.UTC)
        } catch (e: DateTimeException) {
            fail("$CERTDATA: line ${o.line}: a server distrust date that is no time", e)
        }
    }

    private const val SERVER_DATE = "CKA_NSS_SERVER_DISTRUST_AFTER"
    private val TIME = Regex("""[0-4][0-9]([0-9]{2}){5}Z""")
    private val CLOCK = DateTimeFormatter.ofPattern("uuuuMMddHHmmss").withResolverStyle(ResolverStyle.STRICT)
}

/**
 * The strict reading of `certdata.txt`, as the job reads Chromium's `.inc` (B173): line by line, in today's shape alone,
 * so that a reshaped file fails the run and the maintainer updates the grammar.
 */
internal object CertData {
    const val CERTIFICATE = "CKO_CERTIFICATE"
    const val TRUST = "CKO_NSS_TRUST"
    private const val LIST = "CKO_NSS_BUILTIN_ROOT_LIST"
    private const val OCTAL = "MULTILINE_OCTAL"
    private const val BOOL = "CK_BBOOL"

    /** An attribute's value: [octal] for a `MULTILINE_OCTAL` block, else [text]. */
    class Value(
        val text: String,
        val octal: ByteArray?,
    )

    /** One object: its class ([type]), the line it starts on, and its attributes by name. */
    class Object(
        val type: String,
        val line: Int,
        val attributes: Map<String, Value>,
    ) {
        fun text(name: String): String = attributes.getValue(name).text

        fun bytes(name: String): ByteArray = requireNotNull(attributes.getValue(name).octal)
    }

    private val COMMON =
        mapOf(
            "CKA_CLASS" to setOf("CK_OBJECT_CLASS"),
            "CKA_TOKEN" to setOf(BOOL),
            "CKA_PRIVATE" to setOf(BOOL),
            "CKA_MODIFIABLE" to setOf(BOOL),
            "CKA_LABEL" to setOf("UTF8"),
        )
    private val IDENTITY = mapOf("CKA_ISSUER" to setOf(OCTAL), "CKA_SERIAL_NUMBER" to setOf(OCTAL))

    /** The attributes of each class and the types each may have. */
    private val SHAPES: Map<String, Map<String, Set<String>>> =
        mapOf(
            LIST to COMMON,
            CERTIFICATE to
                COMMON + IDENTITY +
                mapOf(
                    "CKA_CERTIFICATE_TYPE" to setOf("CK_CERTIFICATE_TYPE"),
                    "CKA_SUBJECT" to setOf(OCTAL),
                    "CKA_ID" to setOf("UTF8"),
                    "CKA_VALUE" to setOf(OCTAL),
                    "CKA_NSS_MOZILLA_CA_POLICY" to setOf(BOOL),
                    "CKA_NSS_SERVER_DISTRUST_AFTER" to setOf(BOOL, OCTAL),
                    "CKA_NSS_EMAIL_DISTRUST_AFTER" to setOf(BOOL, OCTAL),
                ),
            TRUST to
                COMMON + IDENTITY +
                mapOf(
                    "CKA_CERT_SHA1_HASH" to setOf(OCTAL),
                    "CKA_CERT_MD5_HASH" to setOf(OCTAL),
                    "CKA_TRUST_SERVER_AUTH" to setOf("CK_TRUST"),
                    "CKA_TRUST_EMAIL_PROTECTION" to setOf("CK_TRUST"),
                    "CKA_TRUST_CODE_SIGNING" to setOf("CK_TRUST"),
                    "CKA_TRUST_STEP_UP_APPROVED" to setOf(BOOL),
                ),
        )

    /** The attributes an object may lack: one root of the file has no date attributes at all. */
    private val OPTIONAL = setOf("CKA_NSS_SERVER_DISTRUST_AFTER", "CKA_NSS_EMAIL_DISTRUST_AFTER")

    /** The values a type may have. */
    private val VALUES =
        mapOf(
            "CK_OBJECT_CLASS" to Regex("CKO_[A-Z_]+"),
            BOOL to Regex("CK_TRUE|CK_FALSE"),
            "CK_CERTIFICATE_TYPE" to Regex("CKC_X_509"),
            "CK_TRUST" to Regex("CKT_NSS_(TRUSTED_DELEGATOR|MUST_VERIFY_TRUST|NOT_TRUSTED)"),
            "UTF8" to Regex(""""[^"\\]*""""),
        )
    private val ATTRIBUTE = Regex("""(CKA_[A-Z0-9_]+) ([A-Z0-9_]+)(?: (.+))?""")
    private val BLOCK = Regex("""(\\[0-3][0-7]{2})+""")

    /** Every object of [certdata], in file order. */
    fun objects(certdata: ByteArray): List<Object> {
        val lines = Source.lines(utf8(certdata, Nss.CERTDATA), Nss.CERTDATA)
        val start = lines.indexOf("BEGINDATA")
        if (start < 0) fail("${Nss.CERTDATA} has no BEGINDATA")
        lines.take(start).forEachIndexed { i, line -> if (!blank(line)) stray(i) }
        val out = ArrayList<Object>()
        var attributes = LinkedHashMap<String, Value>()
        var at = start
        var i = start + 1
        while (i < lines.size) {
            val line = lines[i]
            if (blank(line)) {
                i++
                continue
            }
            val (name, type, text) = ATTRIBUTE.matchEntire(line)?.destructured ?: stray(i)
            if (name == "CKA_CLASS") {
                if (attributes.isNotEmpty()) out += shaped(attributes, at)
                attributes = LinkedHashMap()
                at = i
            }
            val end = if (type == OCTAL) end(lines, i) else i
            if (!allowed(name, type, text)) stray(i)
            val octal = if (type == OCTAL) octal(lines, i + 1, end) else null
            if (attributes.put(name, Value(text, octal)) != null) stray(i)
            i = end + 1
        }
        if (attributes.isNotEmpty()) out += shaped(attributes, at)
        return out
    }

    /** Whether some class has the attribute [name] of [type], and [text] is a value of that type. */
    private fun allowed(
        name: String,
        type: String,
        text: String,
    ): Boolean =
        SHAPES.values.any { type in it[name].orEmpty() } &&
            (if (type == OCTAL) text.isEmpty() else VALUES[type]?.matches(text) == true)

    private fun blank(line: String): Boolean = line.isEmpty() || line.startsWith("#")

    /** The object that starts at line index [at], once it has its class's attributes and no other. */
    private fun shaped(
        attributes: Map<String, Value>,
        at: Int,
    ): Object {
        val type = attributes["CKA_CLASS"]?.text
        val shape = SHAPES[type]
        if (type == null || shape == null) stray(at)
        val whole = attributes.keys.all { it in shape } && attributes.keys.containsAll(shape.keys - OPTIONAL)
        if (!whole) fail("${Nss.CERTDATA}: line ${at + 1}: a $type without exactly its attributes")
        return Object(type, at + 1, attributes)
    }

    /** The index of the `END` that closes the octal block whose attribute is at [from]. */
    private fun end(
        lines: List<String>,
        from: Int,
    ): Int {
        var i = from + 1
        while (i < lines.size && BLOCK.matches(lines[i])) i++
        if (i == lines.size || lines[i] != "END") stray(minOf(i, lines.size - 1))
        return i
    }

    private fun octal(
        lines: List<String>,
        from: Int,
        end: Int,
    ): ByteArray {
        val digits = lines.subList(from, end)
        val out = ByteArray(digits.sumOf { it.length / OCTET })
        var n = 0
        for (line in digits) {
            for (k in line.indices step OCTET) out[n++] = line.substring(k + 1, k + OCTET).toInt(8).toByte()
        }
        return out
    }

    /** `\nnn`, one byte. */
    private const val OCTET = 4

    private fun stray(index: Int): Nothing =
        fail("${Nss.CERTDATA}: line ${index + 1} is not a line of the certdata grammar")
}
