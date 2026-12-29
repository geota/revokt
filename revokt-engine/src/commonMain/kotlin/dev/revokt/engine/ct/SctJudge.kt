// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import dev.revokt.CtUnjudged
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.parse.SctItem
import dev.revokt.engine.parse.SignedSct
import dev.revokt.verify.Classified
import dev.revokt.verify.verifyClassified
import okio.ByteString
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString

/** What one item of an SCT list is worth (spec §5.7 "Each SCT"). */
internal sealed interface SctAnswer {
    /** It counts for nothing. */
    data object Ignored : SctAnswer

    /** A verified SCT of [log]. */
    class Good(
        val log: CtLog,
    ) : SctAnswer

    /** It names [log] and could count, but was not checked, for [reason]; [failure] is the verifier's for `VERIFIER`. */
    class Unjudged(
        val log: CtLog,
        val reason: CtUnjudged,
        val failure: Classified? = null,
    ) : SctAnswer
}

/** The issuer whose key an embedded SCT is signed over: the second certificate of the reported path (spec §5.7). */
internal sealed interface SctIssuer {
    /** The path has one certificate. */
    data object None : SctIssuer

    /** The path's second certificate cannot be read. */
    data object Unreadable : SctIssuer

    /** [spkiHash] is the SHA-256 of the issuer's SPKI. */
    class Key(
        val spkiHash: ByteString,
    ) : SctIssuer
}

/**
 * The signature answers of one evaluation, which its shadow shares (spec §5.7 "The shadow"): one per SCT, delivery and,
 * for an embedded SCT, issuer key. They are for the leaf whose DER has the SHA-256 [leafSha256] alone ([requireLeaf]) and
 * for one log list, since neither is in the key. Not thread-safe.
 */
internal class SctSignatures(
    private val verifier: SignatureVerifier,
    private val leafSha256: ByteString,
) {
    private data class Key(
        val sct: ByteString,
        val issuer: ByteString?,
    )

    private val answers = HashMap<Key, Classified>()

    /** Throws unless [leaf] is the one these answers are for: another's SCTs would be answered from this one's. */
    fun requireLeaf(leaf: ParsedCertificate) {
        check(leaf.der.toByteString().sha256() == leafSha256) { "the signature answers are another leaf's" }
    }

    /** The answer for [item] of [log] over [signed]; [issuer] is null for an SCT from the TLS extension. */
    fun check(
        item: SctItem,
        sct: SignedSct,
        log: CtLog,
        issuer: ByteString?,
        signed: () -> ByteArray,
    ): Classified =
        answers.getOrPut(Key(item.bytes, issuer)) {
            verifier.verifyClassified(
                ECDSA_WITH_SHA256.toByteArray(),
                log.spki.toByteArray(),
                signed(),
                sct.signature.toByteArray(),
            )
        }

    companion object {
        const val ECDSA_WITH_SHA256_OID: String = "1.2.840.10045.4.3.2"

        /** `AlgorithmIdentifier { ecdsa-with-SHA256 }`, which SCT algorithms 4 and 3 mean. */
        private val ECDSA_WITH_SHA256 = "300a06082a8648ce3d040302".decodeHex()
    }
}

/** Judges the items of one SCT list against [list] at [nowMillis] (spec §5.7 "Each SCT"). */
internal class SctJudge(
    private val list: CtLogList,
    private val nowMillis: Long,
    private val signatures: SctSignatures,
    private val budget: Int = SIGNATURE_CHECKS,
) {
    /** Throws unless this judges the SCTs of [leaf] ([SctSignatures.requireLeaf]). */
    fun requireLeaf(leaf: ParsedCertificate): Unit = signatures.requireLeaf(leaf)

    /** The answers for [items] from the TLS extension, in order; [signed] gives the bytes a log signed for an SCT. */
    fun tls(
        items: List<SctItem>,
        signed: (SignedSct) -> ByteArray,
    ): List<SctAnswer> = judge(items, issuer = null) { sct, _ -> signed(sct) }

    /** The answers for [items] embedded in the leaf, in order; [signed] is given the issuer's key hash too. */
    fun embedded(
        items: List<SctItem>,
        issuer: SctIssuer,
        signed: (SignedSct, ByteString) -> ByteArray,
    ): List<SctAnswer> = judge(items, issuer) { sct, key -> signed(sct, checkNotNull(key)) }

    private fun judge(
        items: List<SctItem>,
        issuer: SctIssuer?,
        signed: (SignedSct, ByteString?) -> ByteArray,
    ): List<SctAnswer> {
        val seen = HashSet<ByteString>()
        var left = budget
        return items.map { item ->
            val sct = item.sct
            val log = sct?.let { list.logs[it.logId] }
            if (!seen.add(item.bytes) || sct == null || log == null) return@map SctAnswer.Ignored
            unchecked(sct, log, issuer)?.let { return@map it }
            if (left == 0) return@map SctAnswer.Unjudged(log, CtUnjudged.BUDGET)
            left--
            val key = (issuer as? SctIssuer.Key)?.spkiHash
            answer(log, signatures.check(item, sct, log, key) { signed(sct, key) })
        }
    }

    /** Lines 4 to 7: the answer for [sct] when it needs no signature check, else null. */
    private fun unchecked(
        sct: SignedSct,
        log: CtLog,
        issuer: SctIssuer?,
    ): SctAnswer? =
        when {
            sct.isAfter(nowMillis) || (log.tiled && !sct.hasLeafIndex()) || issuer == SctIssuer.None -> {
                SctAnswer.Ignored
            }

            !log.p256 -> {
                SctAnswer.Unjudged(log, CtUnjudged.LOG_KEY)
            }

            sct.hashAlgorithm != SHA256 || sct.signatureAlgorithm != ECDSA -> {
                SctAnswer.Ignored
            }

            issuer == SctIssuer.Unreadable -> {
                SctAnswer.Unjudged(log, CtUnjudged.ISSUER)
            }

            else -> {
                null
            }
        }

    private fun answer(
        log: CtLog,
        checked: Classified,
    ): SctAnswer =
        when {
            checked.error != null || checked.result == VerifyResult.UNSUPPORTED -> {
                SctAnswer.Unjudged(log, CtUnjudged.VERIFIER, checked)
            }

            checked.result == VerifyResult.VERIFIED -> {
                SctAnswer.Good(log)
            }

            else -> {
                SctAnswer.Ignored
            }
        }

    companion object {
        /** The signature checks of one list; the most SCTs seen in a certificate is 13. */
        const val SIGNATURE_CHECKS: Int = 32

        private const val SHA256 = 4
        private const val ECDSA = 3
    }
}
