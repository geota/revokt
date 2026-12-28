// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.DerClause

/**
 * Strict DER (spec §9.2 "Strict DER"), read on the certificate's bytes as presented, envelope included: true only when
 * no [DerClause] fails. The bytes walked are every TLV of `Certificate`, descending into constructed elements and into
 * the `extnValue` of each extension on K8's list; every other `extnValue` and all other primitive content is opaque, as
 * in webpki and mozilla::pkix, which parse no other extension.
 */
internal object StrictDer {
    private const val END_OF_CONTENTS = 0x00
    private const val BOOLEAN = 0x01
    private const val INTEGER = 0x02
    private const val BIT_STRING = 0x03
    private const val OCTET_STRING = 0x04
    private const val SEQUENCE = 0x30
    private const val VERSION = 0xa0
    private const val EXTENSIONS = 0xa3
    private const val CERTIFICATE_ELEMENTS = 3
    private const val SET = 0x31
    private const val CONSTRUCTED = 0x20
    private const val CLASS_MASK = 0xc0
    private const val ISSUER_UID_CONSTRUCTED = 0xa1
    private const val SUBJECT_UID_CONSTRUCTED = 0xa2
    private const val FIRST_YEAR = 1970
    private const val UTC_PIVOT = 50

    private val RSA_ENCRYPTION =
        byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x01, 0x01)
    private val RSASSA_PSS =
        byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x01, 0x0a)

    /** The first failing clause of the parsed certificate [c], or null when it is strict DER. */
    fun firstViolation(c: ParsedCertificate): DerClause? {
        val failed = HashSet<DerClause>()
        encoding(c.der, walkedValues(c), failed)
        if (DerClause.HEADER !in failed) {
            if (c.ignoredElements.isNotEmpty() || constructedUniqueId(c)) failed += DerClause.SHAPE
            if (!times(c)) failed += DerClause.TIME
            if (!c.tbs.signature
                    .bytes(c.tbsBytes)
                    .contentEquals(c.envelope.signatureAlgorithm.bytes(c.der))
            ) {
                failed += DerClause.ALGORITHM
            }
            if (!unusedZero(c.der, c.envelope.signatureValue)) failed += DerClause.BIT_STRING
            key(c, failed)
        }
        return DerClause.entries.firstOrNull { it in failed }
    }

    /**
     * The first failing clause of bytes the parser rejects: an encoding clause (HEADER, BOOLEAN, INTEGER, BIT_STRING), or
     * SHAPE for bytes after the top-level element, a fourth element in `Certificate`, an element after the version
     * INTEGER in `[0]`, or a mistagged `Extension` or `extnValue`, which webpki and mozilla::pkix reject too. Null when their TLVs are strict DER and only the X.509 grammar failed (`PARSE_FAILED(STRUCTURE)`), or when
     * there are no bytes at all (a platform certificate whose `getEncoded()` gave none), which hold no encoding to judge.
     */
    fun encodingViolation(der: ByteArray): DerClause? {
        if (der.isEmpty()) return null
        val failed = HashSet<DerClause>()
        encoding(der, emptySet(), failed)
        return DerClause.entries.firstOrNull { it in failed }
    }

    /**
     * Walks [der] as one top-level TLV, adding each failing encoding clause to [failed]: a header that is not
     * single-octet, definite and minimal; universal tag 0 (end-of-contents, BER's only); a constructed universal type other
     * than SEQUENCE and SET; a BOOLEAN, INTEGER
     * or BIT STRING whose content is not DER; bytes after the element, or a `Certificate` that is [overfull] or has a [mistaggedExtension] (SHAPE). [walked] holds the input offsets of the
     * OCTET STRING contents also descended into.
     */
    private fun encoding(
        der: ByteArray,
        walked: Set<Int>,
        failed: MutableSet<DerClause>,
    ) {
        val ctx = ParseContext()
        try {
            val top = DerReader(der, 0, der.size, ctx)
            val certificate = top.readAny(HeaderSite.CERTIFICATE)
            if (top.hasMore()) failed += DerClause.SHAPE
            visit(der, certificate, failed)
            if (certificate.tag and CONSTRUCTED != 0) {
                if (certificate.tag == SEQUENCE &&
                    (overfull(top.child(certificate)) || mistaggedExtension(top.child(certificate)))
                ) {
                    failed += DerClause.SHAPE
                }
                walk(der, top.child(certificate), walked, failed)
            }
        } catch (_: DerException) {
            failed += DerClause.HEADER
        }
        if (ctx.nonMinimal.isNotEmpty()) failed += DerClause.HEADER
    }

    /**
     * Whether `Certificate`'s content [r] holds more than its three elements, or its first element (the TBS) opens with a
     * `[0]` holding more than the version INTEGER: elements X.509's DER grammar has no place for, which webpki
     * (`read_all`, `TrailingData`) and mozilla::pkix (`der::End`) reject, and the JDK reads past.
     */
    private fun overfull(r: DerReader): Boolean {
        var count = 0
        var tbs: Tlv? = null
        while (r.hasMore()) {
            val t = r.readAny(HeaderSite.CERTIFICATE)
            if (count++ == 0) tbs = t
        }
        if (count > CERTIFICATE_ELEMENTS) return true
        val first = tbs?.takeIf { it.tag == SEQUENCE }?.let { r.child(it) } ?: return false
        if (first.peekTag() != VERSION) return false
        val version = first.child(first.readAny(HeaderSite.VERSION))
        if (version.hasMore()) version.readAny(HeaderSite.VERSION_INTEGER)
        return version.hasMore()
    }

    /**
     * Whether an element of the TBS's `Extensions`, in `Certificate`'s content [r], is not tagged SEQUENCE, or its
     * `extnValue` is not tagged OCTET STRING. The JDK reads an `Extension` tagged SET and an `extnValue` tagged 4 in
     * another class; webpki (`nested_of_mut`, `expect_tag`) and mozilla::pkix (`NestedOf`, `ExpectTagAndGetValue`)
     * reject both.
     */
    private fun mistaggedExtension(r: DerReader): Boolean {
        val tbs = r.readOptional(SEQUENCE, HeaderSite.TBS)?.let { r.child(it) } ?: return false
        while (tbs.hasMore() && tbs.peekTag() != EXTENSIONS) tbs.readAny(HeaderSite.TBS)
        val wrapper = tbs.readOptional(EXTENSIONS, HeaderSite.EXTENSIONS_WRAPPER)?.let { tbs.child(it) } ?: return false
        val list = wrapper.readOptional(SEQUENCE, HeaderSite.EXTENSIONS)?.let { wrapper.child(it) } ?: return false
        while (list.hasMore()) {
            val extension = list.readAny(HeaderSite.EXTENSION)
            if (extension.tag != SEQUENCE) return true
            val e = list.child(extension)
            if (e.hasMore()) e.readAny(HeaderSite.EXTENSION_OID)
            e.readOptional(BOOLEAN, HeaderSite.EXTENSION_CRITICAL)
            if (e.hasMore() && e.peekTag() != OCTET_STRING) return true
        }
        return false
    }

    /** Visits every TLV under [root], depth first with an explicit stack (no recursion, spec §9.2 D5). */
    private fun walk(
        der: ByteArray,
        root: DerReader,
        walked: Set<Int>,
        failed: MutableSet<DerClause>,
    ) {
        val stack = arrayListOf(root)
        while (stack.isNotEmpty()) {
            val r = stack.last()
            if (!r.hasMore()) {
                stack.removeAt(stack.lastIndex)
                continue
            }
            val t = r.readAny(HeaderSite.TBS)
            visit(der, t, failed)
            if (t.tag and CONSTRUCTED != 0 ||
                (t.tag == OCTET_STRING && t.content.start in walked)
            ) {
                stack.add(r.child(t))
            }
        }
    }

    private fun visit(
        der: ByteArray,
        t: Tlv,
        failed: MutableSet<DerClause>,
    ) {
        if (t.tag and CLASS_MASK != 0) return
        when {
            t.tag == END_OF_CONTENTS -> failed += DerClause.HEADER
            t.tag and CONSTRUCTED != 0 -> if (t.tag != SEQUENCE && t.tag != SET) failed += DerClause.HEADER
            t.tag == BOOLEAN -> if (!ExtensionValues.boolean(der, t.content)) failed += DerClause.BOOLEAN
            t.tag == INTEGER -> if (!Keyability.minimalInteger(der, t.content)) failed += DerClause.INTEGER
            t.tag == BIT_STRING -> if (!Keyability.bitStringPadding(der, t.content)) failed += DerClause.BIT_STRING
        }
    }

    /**
     * The input offsets of the `extnValue` contents of K8's extensions. Spans index `Cert.tbs`, which equals the
     * presented TBS content when its header is minimal and definite; otherwise HEADER fails first and nothing more is
     * walked.
     */
    private fun walkedValues(c: ParsedCertificate): Set<Int> {
        if (c.envelope.tbsIndefinite) return emptySet()
        val delta = c.envelope.presentedTbs.content.start - (c.tbsBytes.size - (c.envelope.presentedTbs.content.length))
        return c.tbs.extensions
            .filter { e -> ExtensionGrammars.LISTED.any { Oid.matches(c.tbsBytes, e.oid, it) } }
            .mapTo(HashSet()) { it.value.start + delta }
    }

    /** A unique id in constructed form: X.509 types it as an IMPLICIT BIT STRING, which DER encodes primitive. */
    private fun constructedUniqueId(c: ParsedCertificate): Boolean =
        try {
            val r = DerReader(c.tbsBytes, 0, c.tbsBytes.size, ParseContext())
            val fields = r.child(r.readAny(HeaderSite.TBS))
            var found = false
            while (fields.hasMore()) {
                val tag = fields.readAny(HeaderSite.TBS).tag
                if (tag == ISSUER_UID_CONSTRUCTED || tag == SUBJECT_UID_CONSTRUCTED) found = true
            }
            found
        } catch (_: DerException) {
            true
        }

    /** The year of a time [ProfileTime] accepts: a UTCTime's two digits are 1950 to 2049. */
    private fun year(
        tag: Int,
        b: ByteArray,
        content: Span,
    ): Int {
        val digits = if (tag == DerTime.UTC_TIME) 2 else 4
        val y = (0 until digits).fold(0) { acc, k -> acc * 10 + (b[content.start + k].toInt() - '0'.code) }
        return if (digits == 4) {
            y
        } else if (y < UTC_PIVOT) {
            2000 + y
        } else {
            1900 + y
        }
    }

    /**
     * TIME: both times in the strict form with a valid date from 1970, as webpki (`time.rs`) and mozilla::pkix
     * (`pkixder.cpp` `TimeChoice`) read them; both reject an earlier year as a DER time error.
     */
    private fun times(c: ParsedCertificate): Boolean =
        try {
            val v = c.tbs.validity
            listOf(v.notBefore, v.notAfter).all { span ->
                val t = DerReader(c.tbsBytes, span.start, span.end, ParseContext()).readAny(HeaderSite.NOT_BEFORE)
                ProfileTime.valid(t.tag, c.tbsBytes, t.content) && year(t.tag, c.tbsBytes, t.content) >= FIRST_YEAR
            }
        } catch (_: DerException) {
            false
        }

    /** The SPKI's shape, its BIT STRING with no unused bits, and an RSA key as a DER `RSAPublicKey`. */
    private fun key(
        c: ParsedCertificate,
        failed: MutableSet<DerClause>,
    ) {
        val b = c.tbsBytes
        val (algorithm, bits) = Keyability.spki(b, c.tbs.spki, exact = true) ?: return run { failed += DerClause.KEY }
        if (!unusedZero(b, bits)) {
            failed += DerClause.BIT_STRING
            return
        }
        val oid = algorithm.first
        if (!Oid.matches(b, oid, RSA_ENCRYPTION) && !Oid.matches(b, oid, RSASSA_PSS)) return
        if (!rsaPublicKey(b, Span(bits.start + 1, bits.end))) failed += DerClause.KEY
    }

    /** `RSAPublicKey { INTEGER, INTEGER }` filling [key], with minimal headers and minimal INTEGERs. */
    private fun rsaPublicKey(
        b: ByteArray,
        key: Span,
    ): Boolean =
        try {
            val ctx = ParseContext()
            val r = DerReader(b, key.start, key.end, ctx)
            val fields = r.child(r.read(SEQUENCE, HeaderSite.SPKI))
            r.requireEnd("RSAPublicKey")
            val n = fields.read(INTEGER, HeaderSite.SPKI).content
            val e = fields.read(INTEGER, HeaderSite.SPKI).content
            fields.requireEnd("RSAPublicKey")
            ctx.nonMinimal.isEmpty() && Keyability.minimalInteger(b, n) && Keyability.minimalInteger(b, e)
        } catch (_: DerException) {
            false
        }

    /** A BIT STRING content whose unused-bits octet is present and zero. */
    private fun unusedZero(
        b: ByteArray,
        content: Span,
    ): Boolean = content.length >= 1 && b[content.start].toInt() == 0
}
