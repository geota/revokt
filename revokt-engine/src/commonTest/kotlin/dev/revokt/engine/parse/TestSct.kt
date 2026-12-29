// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.engine.parse.TestDer.bytes
import dev.revokt.engine.parse.TestDer.concat
import dev.revokt.engine.parse.TestDer.tlv

/** A test-only writer of SCT lists (spec §5.6), each part replaceable. */
internal object TestSct {
    val LOG_ID = ByteArray(32) { (it + 1).toByte() }
    val SIGNATURE = bytes(0xaa, 0xbb, 0xcc)

    fun u16(content: ByteArray): ByteArray = bytes(content.size shr 8, content.size and 0xff) + content

    fun u64(v: Long): ByteArray = ByteArray(8) { (v ushr (56 - 8 * it)).toByte() }

    fun item(
        version: Int = 0,
        timestamp: Long = 100,
        extensions: ByteArray = ByteArray(0),
        signature: ByteArray = SIGNATURE,
        logId: ByteArray = LOG_ID,
        algorithms: ByteArray = bytes(4, 3),
    ): ByteArray = concat(bytes(version), logId, u64(timestamp), u16(extensions), algorithms, u16(signature))

    fun list(vararg items: ByteArray): ByteArray = u16(concat(*items.map(::u16).toTypedArray()))

    /** The SCT-list extension whose value is [value], by default the DER OCTET STRING holding one item. */
    fun extension(value: ByteArray = tlv(0x04, list(item()))): ByteArray = TestDer.extension(Oid.SCT_LIST, value)

    fun parsed(der: ByteArray): ParsedCertificate =
        (CertificateParser.parse(der) as CertificateParse.Parsed).certificate

    fun leaf(vararg extensions: ByteArray): ParsedCertificate = parsed(TestCert(extensions = extensions.toList()).der)
}
