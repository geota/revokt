// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser

/**
 * The presented chain as `decide` reads it (spec §5.1 decision steps 2 and 3, §5.3), leaf first. `decide` asks for
 * each certificate's encoded size before it parses any but the leaf, so step 3's `MAX_PRESENTED` and
 * `MAX_PRESENTED_BYTES` cut bounds parsing; it reads the leaf first and each issuer only after that cut. A trust
 * manager's chain reads the platform's certificates on demand (`getEncoded()`, then the §9.2 read fallback), so its
 * reads may throw: on the leaf the throw is the catch boundary's (§5.5), and on an issuer `decide` drops that
 * candidate. [ByteChain] is a chain already in bytes, which never throws.
 */
internal interface PresentedCertificates {
    /** How many certificates were presented. */
    val size: Int

    /** Certificate [i]'s encoding as presented, measured without parsing; 0 for one with no bytes. */
    fun encodedSize(i: Int): Long

    /** Certificate [i]'s bytes as read: what is parsed and hashed. Read once and kept. */
    fun bytes(i: Int): ByteArray

    /** The parse of [bytes] of certificate [i], parsed once and kept. */
    fun parse(i: Int): CertificateParse

    /**
     * Certificate [i]'s bytes without reading it further: [bytes] when `decide` already read it, else its encoding as
     * presented, unparsed (one past step 3's cut, or never reached). For the exemptions' `PresentedChain`, which must
     * not parse what the cut left unparsed.
     */
    fun unparsedBytes(i: Int): ByteArray

    /**
     * Whether certificate [i] has been read ([bytes] or [parse] taken), so [unparsedBytes] returns the bytes read: what a
     * path-cache hit reads again from the live chain, so its exemption sees the bytes the miss's saw.
     */
    fun wasRead(i: Int): Boolean
}

/** A presented chain already in bytes, leaf first: each certificate's encoding is its bytes as read. */
internal class ByteChain(
    private val chain: List<ByteArray>,
) : PresentedCertificates {
    private val parses = arrayOfNulls<CertificateParse>(chain.size)
    private val read = BooleanArray(chain.size)

    override val size: Int get() = chain.size

    override fun encodedSize(i: Int): Long = chain[i].size.toLong()

    override fun bytes(i: Int): ByteArray = chain[i].also { read[i] = true }

    override fun parse(i: Int): CertificateParse {
        read[i] = true
        return parses[i] ?: CertificateParser.parse(chain[i]).also { parses[i] = it }
    }

    override fun unparsedBytes(i: Int): ByteArray = chain[i]

    override fun wasRead(i: Int): Boolean = read[i]
}
