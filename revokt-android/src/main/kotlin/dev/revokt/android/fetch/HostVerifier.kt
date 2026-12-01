// SPDX-FileCopyrightText: The Apache Software Foundation
// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from OkHttp's okhttp3/internal/tls/OkHostnameVerifier.kt (github.com/square/okhttp, tag parent-5.5.1), whose
// header reads:
//
//    Licensed to the Apache Software Foundation (ASF) under one or more
//    contributor license agreements.  See the NOTICE file distributed with
//    this work for additional information regarding copyright ownership.
//    The ASF licenses this file to You under the Apache License, Version 2.0
//    (the "License"); you may not use this file except in compliance with
//    the License.  You may obtain a copy of the License at
//
//       http://www.apache.org/licenses/LICENSE-2.0
//
//    Unless required by applicable law or agreed to in writing, software
//    distributed under the License is distributed on an "AS IS" BASIS,
//    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//    See the License for the specific language governing permissions and
//    limitations under the License.
//
// Modified by revokt contributors, 2026: ported to one internal object without okio (utf8Size ported in place);
// allSubjectAltNames dropped; the IP canonicalisation from Hostnames.kt (see there).

package dev.revokt.android.fetch

import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.util.Locale
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSession

/**
 * `AndroidHttpFetcher`'s per-connection hostname verifier (spec `android.md` "The fetcher"): OkHttp 5.5.1's
 * `OkHostnameVerifier`, ported, so a consumer's global `HttpsURLConnection.setDefaultHostnameVerifier` never reaches a
 * revokt fetch. Android's `HttpsURLConnection` asks the connection's verifier on every new connection, resumed ones
 * included, with no match of its own first. RFC 2818 matching over the subject alternative names only (no CN
 * fallback): a DNS name, lowercased when ASCII, against `dNSName` entries with one left-most `*` label at most; an IP
 * literal, canonicalised, against `iPAddress` entries; a host that is not ASCII never matches.
 */
internal object HostVerifier : HostnameVerifier {
    private const val ALT_DNS_NAME = 2
    private const val ALT_IPA_NAME = 7

    override fun verify(
        host: String,
        session: SSLSession,
    ): Boolean =
        if (!host.isAscii()) {
            false
        } else {
            try {
                verify(host, session.peerCertificates[0] as X509Certificate)
            } catch (_: SSLException) {
                false
            }
        }

    fun verify(
        host: String,
        certificate: X509Certificate,
    ): Boolean =
        when {
            host.canParseAsIpAddress() -> verifyIpAddress(host, certificate)
            else -> verifyHostname(host, certificate)
        }

    /** Returns true if [certificate] matches [ipAddress]. */
    private fun verifyIpAddress(
        ipAddress: String,
        certificate: X509Certificate,
    ): Boolean {
        val canonicalIpAddress = ipAddress.toCanonicalIp() ?: return false
        return getSubjectAltNames(certificate, ALT_IPA_NAME).any { canonicalIpAddress == it.toCanonicalIp() }
    }

    /** Returns true if [certificate] matches [hostname]. */
    private fun verifyHostname(
        hostname: String,
        certificate: X509Certificate,
    ): Boolean {
        val lower = hostname.asciiToLowercase()
        return getSubjectAltNames(certificate, ALT_DNS_NAME).any { verifyHostname(lower, it) }
    }

    /**
     * Like `lowercase()`, except that it does nothing if this contains any non-ASCII characters: lower casing special
     * characters like U+212A (Kelvin) can return ASCII characters that match real host names.
     */
    private fun String.asciiToLowercase(): String = if (isAscii()) lowercase(Locale.US) else this

    /** Returns true if the [String] is ASCII encoded (0-127), as okio's `utf8Size` counts it. */
    private fun String.isAscii(): Boolean = length.toLong() == utf8Size()

    /**
     * Returns true if [hostname] matches the domain name [pattern].
     *
     * @param hostname lower-case host name.
     * @param pattern domain name pattern from certificate. May be a wildcard pattern such as `*.android.com`.
     */
    @Suppress("ReturnCount", "CyclomaticComplexMethod") // OkHttp's structure, kept for the differential.
    internal fun verifyHostname(
        hostname: String?,
        pattern: String?,
    ): Boolean {
        var hostname = hostname
        var pattern = pattern
        // Invalid domain name, or invalid pattern.
        if (hostname.isNullOrEmpty() || hostname.startsWith(".") || hostname.endsWith("..")) return false
        if (pattern.isNullOrEmpty() || pattern.startsWith(".") || pattern.endsWith("..")) return false

        // Normalize hostname and pattern by turning them into absolute domain names if they are not yet absolute:
        // server certificates do not normally contain absolute names or patterns, but they should be treated as
        // absolute, and so should any hostname presented here.
        if (!hostname.endsWith(".")) hostname += "."
        if (!pattern.endsWith(".")) pattern += "."
        // Hostname and pattern are now absolute domain names, and in lower case: domain names are case-insensitive.
        pattern = pattern.asciiToLowercase()

        // Not a wildcard pattern: hostname and pattern must match exactly.
        if ("*" !in pattern) return hostname == pattern

        // Wildcard pattern rules: (1) the asterisk is only permitted in the left-most label and must be the only
        // character there; (2) it cannot match across labels; (3) no wildcard for single-label domain names.
        if (!pattern.startsWith("*.") || pattern.indexOf('*', 1) != -1) return false

        // The asterisk must match one or more characters, so the hostname is at least as long as the pattern.
        if (hostname.length < pattern.length) return false

        // Wildcard pattern for single-label domain name: not permitted.
        if ("*." == pattern) return false

        // Hostname must end with the region of pattern following the asterisk.
        val suffix = pattern.substring(1)
        if (!hostname.endsWith(suffix)) return false

        // The asterisk must not match across domain name labels.
        val suffixStartIndexInHostname = hostname.length - suffix.length
        if (suffixStartIndexInHostname > 0 && hostname.lastIndexOf('.', suffixStartIndexInHostname - 1) != -1) {
            return false
        }
        return true
    }

    @Suppress("LoopWithTooManyJumpStatements") // OkHttp's loop, kept for the differential.
    private fun getSubjectAltNames(
        certificate: X509Certificate,
        type: Int,
    ): List<String> {
        try {
            val subjectAltNames = certificate.subjectAlternativeNames ?: return emptyList()
            val result = mutableListOf<String>()
            for (subjectAltName in subjectAltNames) {
                if (subjectAltName == null || subjectAltName.size < 2) continue
                if (subjectAltName[0] != type) continue
                val altName = subjectAltName[1] ?: continue
                result.add(altName as String)
            }
            return result
        } catch (_: CertificateParsingException) {
            return emptyList()
        }
    }
}

/** okio's `String.utf8Size()`: the UTF-8 length, an unpaired surrogate counting as one byte (its `?` replacement). */
@Suppress("MagicNumber") // UTF-8's own boundaries.
internal fun String.utf8Size(): Long {
    var result = 0L
    var i = 0
    while (i < length) {
        val c = this[i].code
        when {
            c < 0x80 -> {
                result++
                i++
            }

            c < 0x800 -> {
                result += 2
                i++
            }

            c < 0xd800 || c > 0xdfff -> {
                result += 3
                i++
            }

            else -> {
                val low = if (i + 1 < length) this[i + 1].code else 0
                if (c > 0xdbff || low < 0xdc00 || low > 0xdfff) {
                    result++
                    i++
                } else {
                    result += 4
                    i += 2
                }
            }
        }
    }
    return result
}
