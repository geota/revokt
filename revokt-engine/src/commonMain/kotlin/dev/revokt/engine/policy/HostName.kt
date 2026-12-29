// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.policy

import dev.revokt.engine.walker.SubjectNames

/** What a condition takes the host for (spec §4.1 "The host"). */
internal object HostName {
    private const val MAX_NAME = 253

    /**
     * The longest suffix. 1,482 labels of one or two characters still fit below it, and far more below a shorter one, so no
     * condition can list every name below a suffix (spec §4.1 "The host").
     */
    const val MAX_SUFFIX: Int = 250
    private const val MAX_LABEL = 63
    private const val MAX_HEX = 4
    private const val V6_GROUPS = 8

    /** The longest text of an IPv6 address: six groups, and an IPv4 address. */
    private const val MAX_ADDRESS = 45

    /**
     * The DNS name in [host], which is host': "" for an IP address, which is known to have none, and null where it cannot
     * be told, for no host and for any other text.
     */
    fun read(host: String?): String? =
        when {
            host == null -> null
            isName(host) -> host
            isAddress(host) -> ""
            else -> null
        }

    /** Whether [text] is a DNS name as host' writes one. No name's last label is a number: resolvers read an address there. */
    fun isName(text: String): Boolean {
        if (text.length > MAX_NAME) return false
        val labels = text.split('.')
        return labels.all {
            it.length in 1..MAX_LABEL &&
                it.all { c ->
                    c in 'a'..'z' || c in '0'..'9' || c in "-_"
                }
        } &&
            !isNumber(labels.last())
    }

    /** Whether [text] is a DNS name that a condition can take every name within. */
    fun isSuffix(text: String): Boolean = text.length <= MAX_SUFFIX && isName(text)

    /** [host], then what follows each of its dots: every name it is within, the longest first. */
    fun suffixes(host: String): Sequence<String> =
        generateSequence(0) { from -> (host.indexOf('.', from) + 1).takeIf { it > 0 } }.map(host::substring)

    private fun isNumber(label: String): Boolean =
        label.all { it in '0'..'9' } || (label.startsWith("0x") && label.drop(2).all(::isHex))

    private fun isHex(c: Char): Boolean = c in '0'..'9' || c in 'a'..'f'

    /** Four decimal numbers, or RFC 4291's text of an IPv6 address, which the JDK can give in brackets and with a zone. */
    private fun isAddress(text: String): Boolean {
        val bracketed = text.startsWith('[') && text.endsWith(']') && text.length > 1
        val from = if (bracketed) 1 else 0
        val to = if (bracketed) text.length - 1 else text.length
        val zone = text.indexOf('%')
        val end = if (zone < 0) to else zone
        // Any longer text is none, and is not split.
        if (end - from > MAX_ADDRESS) return false
        return isIpv4(text) || (isIpv6(text.substring(from, end)) && (zone < 0 || isZone(text.substring(zone + 1, to))))
    }

    private fun isZone(text: String): Boolean =
        text.isNotEmpty() && text.all { it in 'a'..'z' || it in '0'..'9' || it in "-._~" }

    private fun isIpv4(text: String): Boolean = SubjectNames.ipv4(text.encodeToByteArray()) != null

    private fun isIpv6(text: String): Boolean {
        val sides = text.split("::")
        val groups = sides.mapIndexed { i, side -> groups(side, isEnd = i == sides.lastIndex) ?: return false }.sum()
        return when (sides.size) {
            1 -> groups == V6_GROUPS
            2 -> groups < V6_GROUPS
            else -> false
        }
    }

    /** How many groups of 16 bits [side] of a `::` writes, or null if it is none; an IPv4 address at the end is two. */
    private fun groups(
        side: String,
        isEnd: Boolean,
    ): Int? {
        if (side.isEmpty()) return 0
        val parts = side.split(':')
        val mapped = isEnd && isIpv4(parts.last())
        val hex = if (mapped) parts.dropLast(1) else parts
        return (hex.size + if (mapped) 2 else 0).takeIf { hex.all { it.length in 1..MAX_HEX && it.all(::isHex) } }
    }
}
