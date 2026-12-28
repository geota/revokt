// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * Whether the platform accepts a path it did not name itself, for this handshake's host (spec §4.1 "On Android"): a path
 * that answers a condition must hold for the platform too, by its algorithm constraints and its host's own
 * anchors. One lives as long as its decision, so the shadow policy shares the answers.
 */
internal class PlatformQuestion(
    private val platform: StepFour,
    private val canonicaliser: (ByteArray) -> String?,
) {
    private val answers = HashMap<List<ByteString>, Boolean>()

    /**
     * Whether the platform verifies the path [ders], leaf first and root last, by the same path, or names no path for
     * this delegate, so that there is nothing to ask. With a host, decision step 4 has shown that it names them, so no
     * answer is a no, as a throw or another path is. It is asked at host' only: decision step 4's retry at no host is
     * for the presented chain.
     */
    fun accepts(ders: List<ByteArray>): Boolean =
        answers.getOrPut(ders.map { it.toByteString() }) {
            when (val call = platformCall(ders.first()) { platform.paths.verified(platform.host, ders) }) {
                is PlatformCall.Verified -> {
                    same(ders, call.ders)
                }

                PlatformCall.Failed -> {
                    false
                }

                PlatformCall.Unavailable -> {
                    platform.host == null
                }
            }
        }

    /** The same certificates by bytes, but for the root, which the platform may hold as another certificate of it. */
    private fun same(
        path: List<ByteArray>,
        answer: List<ByteArray>,
    ): Boolean =
        path.size == answer.size &&
            path.indices.all { i ->
                path[i].contentEquals(answer[i]) || (i == path.lastIndex && root(path[i]) == root(answer[i]))
            }

    /** The root [der] is a certificate of; its bytes when they cannot be read, which no other certificate shares. */
    private fun root(der: ByteArray): Any =
        when (val parse = CertificateParser.parse(der)) {
            is CertificateParse.Parsed -> RootIdentity.of(MatchKeys.of(parse.certificate), canonicaliser)
            is CertificateParse.Failed -> der.toByteString()
        }
}
