// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.RevoktLimits
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.SignedBytes
import dev.revokt.engine.parse.VerifierInput
import dev.revokt.verify.verifyClassified
import okio.ByteString
import okio.ByteString.Companion.toByteString

/** What the L1/L2 layer tests when no path was found (onecrl.md §4 "With no path"), or none in date ("In date"). */
internal interface Unpathed<C : PathMatchCertificate> {
    /** Every presented certificate the parser reads, in presented order, read on first use. */
    val presented: List<C>

    /** The snapshot's certificates. One that was not presented counts only when it [issuedPresented]. */
    val anchors: List<C>

    /** Whether [parent] may have issued the presented [child]: false only when it is known that it did not. */
    fun mayHaveIssued(
        child: C,
        parent: C,
    ): Boolean

    /**
     * Whether [anchor] issued a presented certificate, one the parser rejects included. The store holds anchors that have
     * nothing to do with the chain, so an undecided one counts only when the certificate itself points to it, or cannot be
     * read to say.
     */
    fun issuedPresented(anchor: C): Boolean

    /**
     * The distinct keys of the presented certificates other than the leaf and its copies that [revoked] holds for and that
     * signed the leaf, in presented order (spec §5.1 step 7 "With no path"). Lazy: a key is given out before the next is
     * asked about, so a later throw of [revoked] takes nothing back. A key is verified only once [revoked] held for it, and
     * an undecided link is none: any key in a filter answers something for any serial.
     */
    fun leafIssuers(revoked: (ByteString) -> Boolean): Sequence<ByteString>
}

/**
 * [Unpathed] for a presented [chain], its certificates those the walk [read], or, when none ran, those at [issued] that
 * the parser reads. Who issued what is decided by signature: the platform verified every link it accepted, so a key that
 * does not verify a certificate did not issue it, whatever the names say.
 *
 * A link is undecided when [verifier] answers `UNSUPPORTED` or throws, when its `INVALID` may be a refusal to evaluate
 * the signature ([Evaluable]), or once [RevoktLimits.MAX_EXPLORED] distinct links were verified, which bounds what a
 * server can make one decision verify. An undecided parent may have issued the child when it is related to it as the
 * walker's candidates are ([CandidateIndex.isRelated], by the platform's own canonical names, which every link the
 * platform accepted chains by) and its key can have made that signature ([KeyFamily]).
 *
 * A certificate of [chain] (at [issued], or the leaf) that the parser rejects has no fields, but its envelope still says
 * what was signed, so an anchor is ruled out when its key does not verify it or cannot have made it. When the link is
 * otherwise undecided, or the certificate cannot be split or read at all, nothing says who issued it, so every anchor
 * may have.
 */
internal class PresentedUnpathed(
    private val chain: PresentedCertificates,
    private val issued: Iterable<Int>,
    private val index: CandidateIndex,
    private val verifier: SignatureVerifier,
    read: List<Cert>?,
) : Unpathed<Cert> {
    /** Each distinct link verified, by the child's and the parent key's hashes: a repeated certificate costs nothing. */
    private val verified = HashMap<Pair<ByteString, ByteString>, VerifyResult>()

    override val presented: List<Cert> by lazy {
        read ?: issued.mapNotNull { i ->
            (issuer { chain.parse(i) } as? CertificateParse.Parsed)?.let { index.cert(it.certificate) }
        }
    }
    override val anchors: List<Cert> get() = index.store

    /** What each certificate the parser rejects says was signed, null for one that cannot be split or read. */
    private val rejected: List<Child?> by lazy {
        (listOf(0) + issued)
            .filter { i -> issuer { chain.parse(i) } !is CertificateParse.Parsed }
            .map { i ->
                issuer {
                    val der = chain.bytes(i)
                    CertificateParser.signed(der)?.let { Child(der.toByteString().sha256(), it) }
                }
            }
    }

    override fun mayHaveIssued(
        child: Cert,
        parent: Cert,
    ): Boolean =
        issued(Child(child.bytesHash, SignedBytes(child.tbsSigAlg, child.tbs, child.sig)), parent) {
            index.isRelated(parent, child)
        }

    override fun issuedPresented(anchor: Cert): Boolean =
        presented.any { mayHaveIssued(it, anchor) } ||
            rejected.any { it == null || issued(it, anchor) { true } }

    override fun leafIssuers(revoked: (ByteString) -> Boolean): Sequence<ByteString> {
        val leaf = presented.first()
        val child = Child(leaf.bytesHash, SignedBytes(leaf.tbsSigAlg, leaf.tbs, leaf.sig))
        return presented
            .asSequence()
            .filter { it.bytesHash != leaf.bytesHash }
            .distinctBy { it.spkiHash }
            .filter { revoked(it.spkiHash) && signedLeaf(child, it) }
            .map { it.spkiHash }
    }

    /**
     * Whether [parent]'s key verifies the [leaf]. What the L1/L2 layer verified is read, and nothing is added to it: a
     * shadow runs that layer again over the same links, and must find those past its bound undecided as before. The bound
     * is not this one's, since the presented certificates are few.
     */
    private fun signedLeaf(
        leaf: Child,
        parent: Cert,
    ): Boolean = (verified[leaf.hash to parent.spkiHash] ?: evaluate(leaf, parent)) == VerifyResult.VERIFIED

    /** Whether [parent]'s key signed [child]; when that is undecided, whether it can have and they are [related]. */
    private fun issued(
        child: Child,
        parent: Cert,
        related: () -> Boolean,
    ): Boolean {
        val oid = VerifierInput.algorithm(child.signed.algorithm)?.oid
        if (oid != null && !KeyFamily.compatible(parent, oid)) return false
        return when (verify(child, parent)) {
            VerifyResult.VERIFIED -> true
            VerifyResult.INVALID -> !Evaluable.evaluates(child.signed, parent.spki) && related()
            VerifyResult.UNSUPPORTED -> related()
        }
    }

    /** [child] under [parent]'s key, `UNSUPPORTED` when [verifier] throws or the bound is reached. */
    private fun verify(
        child: Child,
        parent: Cert,
    ): VerifyResult {
        val link = child.hash to parent.spkiHash
        verified[link]?.let { return it }
        if (verified.size == RevoktLimits.MAX_EXPLORED) return VerifyResult.UNSUPPORTED
        return evaluate(child, parent).also { verified[link] = it }
    }

    private fun evaluate(
        child: Child,
        parent: Cert,
    ): VerifyResult {
        val signed = child.signed
        val classified = verifier.verifyClassified(signed.algorithm, parent.spki, signed.tbs, signed.signature)
        return if (classified.error == null) classified.result else VerifyResult.UNSUPPORTED
    }

    /** A certificate as a link's lower end: its bytes' [hash] and what it says was [signed]. */
    private class Child(
        val hash: ByteString,
        val signed: SignedBytes,
    )
}

/**
 * [Unpathed] for a caller's verified [path] whose leaf the parser rejects. It holds its own anchor, so no snapshot is
 * read, and it is ordered and trusted, so a certificate's issuer is the next one and nothing is verified.
 */
internal class VerifiedUnpathed(
    path: List<ByteArray>,
) : Unpathed<PathMatchCertificate> {
    /** The certificates after the leaf, null where unreadable: such a gap is never bridged. */
    private val rest: List<PathMatchCertificate?> by lazy {
        path.drop(1).map { der ->
            (CertificateParser.parse(der) as? CertificateParse.Parsed)?.let { MatchKeys.of(it.certificate) }
        }
    }

    override val presented: List<PathMatchCertificate> get() = rest.filterNotNull()
    override val anchors: List<PathMatchCertificate> get() = emptyList()

    override fun mayHaveIssued(
        child: PathMatchCertificate,
        parent: PathMatchCertificate,
    ): Boolean = rest.zipWithNext().any { (c, next) -> c === child && next === parent }

    override fun issuedPresented(anchor: PathMatchCertificate): Boolean = false

    /** None: a leaf the parser rejects has no serial to ask about. */
    override fun leafIssuers(revoked: (ByteString) -> Boolean): Sequence<ByteString> = emptySequence()
}
