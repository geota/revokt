// SPDX-FileCopyrightText: 2021 Square, Inc.
// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from OkHttp's okhttp3/internal/-HostnamesCommon.kt and Char.parseHexDigit from -UtilCommon.kt
// (github.com/square/okhttp, tag parent-5.5.1), whose header reads:
//
//   Copyright (C) 2021 Square, Inc.
//
//   Licensed under the Apache License, Version 2.0 (the "License");
//   you may not use this file except in compliance with the License.
//   You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//
//   Unless required by applicable law or agreed to in writing, software
//   distributed under the License is distributed on an "AS IS" BASIS,
//   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//   See the License for the specific language governing permissions and
//   limitations under the License.
//
// Modified by revokt contributors, 2026: only what OkHostnameVerifier's IP branch reads; toCanonicalHost renamed
// toCanonicalIp, its IDN ToASCII step (IDNA mapping, NFC, Punycode) replaced by refusing anything but ASCII digits and
// dots without a colon, on which that step is the identity; okio's Buffer replaced by StringBuilder.

package dev.revokt.android.fetch

/**
 * Quick and dirty pattern to differentiate IP addresses from hostnames, an approximation of Android's private
 * `InetAddress#isNumeric`: IPv6 as a hex string with at least one colon, possibly with dots after the first colon; IPv4
 * as decimal digits and dots. Strings like "a:.23" and "54" match too and are verified as IP addresses, the stricter
 * verification.
 */
private val VERIFY_AS_IP_ADDRESS = "([0-9a-fA-F]*:[0-9a-fA-F:.]*)|([\\d.]+)".toRegex()

/** The only strings without a colon that [toCanonicalIp] reads: ASCII digits and dots. */
private val DIGITS_AND_DOTS = "[0-9.]+".toRegex()

/** Returns true if this string is not a host name and might be an IP address. */
internal fun String.canParseAsIpAddress(): Boolean = VERIFY_AS_IP_ADDRESS.matches(this)

/**
 * This IP address in canonical form, or null: an IPv6 literal (in brackets or not) as RFC 5952 text, an IPv4-mapped one
 * as its IPv4 address; anything without a colon only when it is ASCII digits and dots with valid label lengths, as
 * itself. OkHttp runs IDN ToASCII on the latter, which leaves digits and dots unchanged; everything else is null here,
 * which never matches, where OkHttp's ToASCII output could only ever equal another non-numeric string.
 */
internal fun String.toCanonicalIp(): String? {
    val host: String = this
    // If the input contains a :, it's an IPv6 address.
    if (":" in host) {
        // If the input is encased in square braces "[...]", drop 'em.
        val inetAddressByteArray =
            (
                if (host.startsWith("[") && host.endsWith("]")) {
                    decodeIpv6(host, 1, host.length - 1)
                } else {
                    decodeIpv6(host, 0, host.length)
                }
            ) ?: return null
        val address = canonicalizeInetAddress(inetAddressByteArray)
        if (address.size == IPV6_SIZE) return inet6AddressToAscii(address)
        if (address.size == IPV4_SIZE) return inet4AddressToAscii(address) // An IPv4-mapped IPv6 address.
        throw AssertionError("Invalid IPv6 address: '$host'")
    }
    if (!DIGITS_AND_DOTS.matches(host)) return null
    if (host.containsInvalidLabelLengths()) return null
    return host
}

/**
 * Returns true if the length is not valid for DNS (empty or greater than 253 characters), or if any label is longer
 * than 63 characters. Trailing dots are okay.
 */
@Suppress("MagicNumber", "LoopWithTooManyJumpStatements") // DNS's own limits; OkHttp's loop.
private fun String.containsInvalidLabelLengths(): Boolean {
    if (length !in 1..253) return true
    var labelStart = 0
    while (true) {
        val dot = indexOf('.', startIndex = labelStart)
        val labelLength = if (dot == -1) length - labelStart else dot - labelStart
        if (labelLength !in 1..63) return true
        if (dot == -1) break
        if (dot == length - 1) break // Trailing '.' is allowed.
        labelStart = dot + 1
    }
    return false
}

/** Decodes an IPv6 address like 1111:2222:3333:4444:5555:6666:7777:8888 or ::1. */
@Suppress("ReturnCount", "CyclomaticComplexMethod", "LoopWithTooManyJumpStatements", "MagicNumber", "NestedBlockDepth")
private fun decodeIpv6(
    input: String,
    pos: Int,
    limit: Int,
): ByteArray? {
    val address = ByteArray(IPV6_SIZE)
    var b = 0
    var compress = -1
    var groupOffset = -1

    var i = pos
    while (i < limit) {
        if (b == address.size) return null // Too many groups.

        // Read a delimiter.
        if (i + 2 <= limit && input.startsWith("::", startIndex = i)) {
            // Compression "::" delimiter, which is anywhere in the input, including its prefix.
            if (compress != -1) return null // Multiple "::" delimiters.
            i += 2
            b += 2
            compress = b
            if (i == limit) break
        } else if (b != 0) {
            // Group separator ":" delimiter.
            if (input.startsWith(":", startIndex = i)) {
                i++
            } else if (input.startsWith(".", startIndex = i)) {
                // If we see a '.', rewind to the beginning of the previous group and parse as IPv4.
                if (!decodeIpv4Suffix(input, groupOffset, limit, address, b - 2)) return null
                b += 2 // We rewound two bytes and then added four.
                break
            } else {
                return null // Wrong delimiter.
            }
        }

        // Read a group, one to four hex digits.
        var value = 0
        groupOffset = i
        while (i < limit) {
            val hexDigit = input[i].parseHexDigit()
            if (hexDigit == -1) break
            value = (value shl 4) + hexDigit
            i++
        }
        val groupLength = i - groupOffset
        if (groupLength == 0 || groupLength > 4) return null // Group is the wrong size.

        // We've successfully read a group. Assign its value to our byte array.
        address[b++] = (value.ushr(8) and 0xff).toByte()
        address[b++] = (value and 0xff).toByte()
    }

    // All done. If compression happened, move the bytes after it to the end of the address.
    if (b != address.size) {
        if (compress == -1) return null // Address didn't have compression or enough groups.
        address.copyInto(address, address.size - (b - compress), compress, b)
        address.fill(0.toByte(), compress, compress + (address.size - b))
    }
    return address
}

/** Decodes an IPv4 address suffix of an IPv6 address, like 1111::5555:6666:192.168.0.1. */
@Suppress("ReturnCount", "MagicNumber") // OkHttp's.
private fun decodeIpv4Suffix(
    input: String,
    pos: Int,
    limit: Int,
    address: ByteArray,
    addressOffset: Int,
): Boolean {
    var b = addressOffset
    var i = pos
    while (i < limit) {
        if (b == address.size) return false // Too many groups.

        // Read a delimiter.
        if (b != addressOffset) {
            if (input[i] != '.') return false // Wrong delimiter.
            i++
        }

        // Read 1 or more decimal digits for a value in 0..255.
        var value = 0
        val groupOffset = i
        while (i < limit) {
            val c = input[i]
            if (c < '0' || c > '9') break
            if (value == 0 && groupOffset != i) return false // Reject unnecessary leading '0's.
            value = value * 10 + c.code - '0'.code
            if (value > 255) return false // Value out of range.
            i++
        }
        val groupLength = i - groupOffset
        if (groupLength == 0) return false // No digits.

        // We've successfully read a byte.
        address[b++] = value.toByte()
    }
    // Check for too few groups. We wanted exactly four.
    return b == addressOffset + 4
}

/** Encodes an IPv6 address in canonical form according to RFC 5952. */
@Suppress("MagicNumber") // OkHttp's.
private fun inet6AddressToAscii(address: ByteArray): String {
    // Go through the address looking for the longest run of 0s. Each group is 2-bytes. A run must be longer than one
    // group (section 4.2.2). If there are multiple equal runs, the first one must be used (section 4.2.3).
    var longestRunOffset = -1
    var longestRunLength = 0
    run {
        var i = 0
        while (i < address.size) {
            val currentRunOffset = i
            while (i < 16 && address[i].toInt() == 0 && address[i + 1].toInt() == 0) {
                i += 2
            }
            val currentRunLength = i - currentRunOffset
            if (currentRunLength > longestRunLength && currentRunLength >= 4) {
                longestRunOffset = currentRunOffset
                longestRunLength = currentRunLength
            }
            i += 2
        }
    }

    // Emit each 2-byte group in hex, separated by ':'. The longest run of zeroes is "::".
    val result = StringBuilder()
    var i = 0
    while (i < address.size) {
        if (i == longestRunOffset) {
            result.append(':')
            i += longestRunLength
            if (i == 16) result.append(':')
        } else {
            if (i > 0) result.append(':')
            val group = (address[i].toInt() and 0xff) shl 8 or (address[i + 1].toInt() and 0xff)
            result.append(Integer.toHexString(group))
            i += 2
        }
    }
    return result.toString()
}

/**
 * Returns the canonical address for [address]: an IPv6 address mapped to an IPv4 address gives the IPv4 address,
 * anything else is [address].
 */
private fun canonicalizeInetAddress(address: ByteArray): ByteArray =
    if (isMappedIpv4Address(address)) address.sliceArray(12 until IPV6_SIZE) else address

/** Returns true for IPv6 addresses like `0000:0000:0000:0000:0000:ffff:XXXX:XXXX`. */
@Suppress("ReturnCount", "MagicNumber") // OkHttp's.
private fun isMappedIpv4Address(address: ByteArray): Boolean {
    if (address.size != IPV6_SIZE) return false
    for (i in 0 until 10) {
        if (address[i] != 0.toByte()) return false
    }
    if (address[10] != 255.toByte()) return false
    if (address[11] != 255.toByte()) return false
    return true
}

/** Encodes an IPv4 address in canonical form according to RFC 4001. */
private fun inet4AddressToAscii(address: ByteArray): String {
    require(address.size == IPV4_SIZE)
    return address.joinToString(".") { (it.toInt() and 0xff).toString() }
}

private fun Char.parseHexDigit(): Int =
    when (this) {
        in '0'..'9' -> this - '0'
        in 'a'..'f' -> this - 'a' + 10
        in 'A'..'F' -> this - 'A' + 10
        else -> -1
    }

private const val IPV6_SIZE = 16
private const val IPV4_SIZE = 4
