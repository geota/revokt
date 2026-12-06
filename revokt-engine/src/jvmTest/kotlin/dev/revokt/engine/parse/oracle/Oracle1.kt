// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.oracle

import dev.revokt.engine.parse.producer.ProducerCorpus
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Oracle 1 of spec §9.2: the JDK's `SUN` `CertificateFactory`, run live on the test JDK (`-Prevokt.testJdk`), with the
 * §9.2 Java field normalisation. A platform getter that throws on an accepted certificate marks its field
 * `unavailable`.
 */
internal object Oracle1 : PlatformOracle {
    override val ocspNoCheckEmpty = true

    /** A definite TLV header: its length in octets and its content length. */
    class Header(
        val size: Int,
        val length: Long,
    ) {
        fun end(p: Int): Long = p + size + length
    }

    override val factory: CertificateFactory = CertificateFactory.getInstance("X.509", "SUN")

    override val id = "1"

    override val version: String = Runtime.version().feature().toString()

    override val label: String = "oracle 1 (JDK ${System.getProperty("java.runtime.version")})"

    /** The bytes revokt reads for an accepted certificate as a replay input: its `getEncoded()` (spec §5.3). */
    override fun read(
        name: String,
        certificate: X509Certificate,
    ): ProducerCorpus.Input = ProducerCorpus.Input("$name (encoded)", certificate.encoded)

    /** The definite header at [p] whose content fits in [b], or null (indefinite, five or more length octets, overrun). */
    fun header(
        b: ByteArray,
        p: Int,
    ): Header? {
        if (p + 1 >= b.size) return null
        val first = b[p + 1].toInt() and 0xff
        val count = if (first < 0x80) 0 else first and 0x7f
        if (first == 0x80 || count > 4 || p + 2 + count > b.size) return null
        val length =
            if (count == 0) {
                first.toLong()
            } else {
                (0 until count).fold(0L) { n, i -> (n shl 8) or (b[p + 2 + i].toLong() and 0xff) }
            }
        return Header(2 + count, length).takeIf { it.end(p) <= b.size }
    }
}
