// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.oracle

import dev.revokt.engine.parse.Extension
import dev.revokt.engine.parse.ParsedCertificate
import java.math.BigInteger
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal

/**
 * The §9.2 Java field normalisation, applied to any platform oracle's `X509Certificate` against revokt's parse. A
 * platform getter that throws on an accepted certificate marks its field `unavailable`.
 *
 * Shared by revokt-engine's JVM replay and revokt-android's instrumented tier (`src/platformView`, #386), so the
 * comparison an emulator image records is the one the JVM oracles run: it reads only the JDK and revokt's parse.
 */
internal object JavaFields {
    /** One normalised field comparison: [mismatch] is null when the field agrees, [unavailable] when its getter threw. */
    class Field(
        val name: String,
        val mismatch: String?,
        val unavailable: Boolean = false,
    )

    /**
     * The §9.2 normalised fields of [x509] against revokt's [c]: the serial by value, the SPKI by SHA-256, the names in
     * `CANONICAL` form, every extension value unwrapped, the critical OIDs and the validity in epoch milliseconds.
     * revokt's side is computed outside the getter's guard, so only the platform can make a field `unavailable`: its
     * getter, or, for a name, its own `X500Principal` refusing revokt's raw bytes (Android's libcore can, where the JDK
     * does not), since the normalisation is the platform's.
     */
    fun compare(
        x509: X509Certificate,
        c: ParsedCertificate,
        ocspNoCheckEmpty: Boolean = false,
    ): List<Field> {
        val extensions = c.tbs.extensions
        return listOf(
            field("serial", c.rawSerial().takeIf { it.isNotEmpty() }?.let(::BigInteger)) { x509.serialNumber },
            field("spki", sha(c.rawSpki())) { sha(x509.publicKey.encoded) },
            name("issuer", c.rawIssuer()) { x509.issuerX500Principal },
            name("subject", c.rawSubject()) { x509.subjectX500Principal },
            // `getExtensionValue` answers one value per OID, the first where a platform accepts duplicates (Conscrypt).
            field(
                "extensions",
                extensions.reversed().associate { e ->
                    val value = hex(e.value.bytes(c.tbsBytes))
                    // The JDK reports id-pkix-ocsp-nocheck empty whatever it carries (spec §9.2 revision 44).
                    name(e) to if (ocspNoCheckEmpty && e.oidDotted == OCSP_NO_CHECK) "" else value
                },
            ) {
                (x509.criticalExtensionOIDs.orEmpty() + x509.nonCriticalExtensionOIDs.orEmpty()).associateWith {
                    unwrap(x509.getExtensionValue(it))
                }
            },
            field("critical", extensions.filter { it.critical }.map(::name).toSet()) {
                x509.criticalExtensionOIDs.orEmpty()
            },
            field("notBefore", c.tbs.validity.notBeforeMillis) { x509.notBefore.time },
            field("notAfter", c.tbs.validity.notAfterMillis) { x509.notAfter.time },
        )
    }

    @Suppress("TooGenericExceptionCaught") // §9.2: a platform getter that throws marks its field unavailable
    private fun field(
        name: String,
        revokt: Any?,
        platform: () -> Any?,
    ): Field =
        try {
            val value = platform()
            Field(name, if (value == revokt) null else "platform $value, revokt $revokt")
        } catch (e: RuntimeException) {
            Field(name, "getter threw $e", unavailable = true)
        }

    /**
     * A name field: revokt's [raw] name and the platform's principal, both as `X500Principal(raw).getName(CANONICAL)`.
     * Where the runtime's `X500Principal` refuses [raw], the comparison cannot be made and the field is `unavailable`.
     */
    private fun name(
        name: String,
        raw: ByteArray,
        platform: () -> X500Principal,
    ): Field {
        val revokt =
            try {
                canonical(X500Principal(raw))
            } catch (e: IllegalArgumentException) {
                return Field(name, "the runtime's X500Principal refuses revokt's raw name: $e", unavailable = true)
            }
        return field(name, revokt) { canonical(platform()) }
    }

    /** The dotted OID, or a placeholder no JDK OID equals where revokt cannot name it. */
    private fun name(e: Extension): String = e.oidDotted ?: "unnamed@${e.oid.start}"

    /**
     * `getExtensionValue`'s DER OCTET STRING, unwrapped to its content (hex): everything after a definite header of at
     * most four length octets whose content fits, else null.
     */
    private fun unwrap(wrapped: ByteArray?): String? {
        if (wrapped == null || wrapped.isEmpty() || wrapped[0] != 0x04.toByte()) return null
        val header = headerSize(wrapped) ?: return null
        return hex(wrapped.copyOfRange(header, wrapped.size))
    }

    /** The size of the definite header at the start of [b] whose content fits in [b], or null. */
    private fun headerSize(b: ByteArray): Int? {
        if (b.size < 2) return null
        val first = b[1].toInt() and BYTE
        val count = if (first < LONG_FORM) 0 else first and LENGTH_OCTETS
        if (first == LONG_FORM || count > MAX_LENGTH_OCTETS || 2 + count > b.size) return null
        val length =
            if (count == 0) {
                first.toLong()
            } else {
                (0 until count).fold(0L) { n, i -> (n shl Byte.SIZE_BITS) or (b[2 + i].toLong() and BYTE.toLong()) }
            }
        return (2 + count).takeIf { it + length <= b.size }
    }

    private fun canonical(p: X500Principal): String = p.getName(X500Principal.CANONICAL)

    /** Lower-case hex SHA-256 of [b]. */
    fun sha(b: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(b))

    /** Lower-case hex of [b]. */
    fun hex(b: ByteArray): String {
        val out = StringBuilder(b.size * 2)
        for (x in b) {
            val v = x.toInt() and BYTE
            out.append(HEX[v ushr NIBBLE]).append(HEX[v and LOW_NIBBLE])
        }
        return out.toString()
    }

    /** id-pkix-ocsp-nocheck (RFC 6960 §4.2.2.2.1), whose value is NULL. */
    private const val OCSP_NO_CHECK = "1.3.6.1.5.5.7.48.1.5"

    private const val HEX = "0123456789abcdef"
    private const val BYTE = 0xff
    private const val LONG_FORM = 0x80
    private const val LENGTH_OCTETS = 0x7f
    private const val MAX_LENGTH_OCTETS = 4
    private const val NIBBLE = 4
    private const val LOW_NIBBLE = 0x0f
}
