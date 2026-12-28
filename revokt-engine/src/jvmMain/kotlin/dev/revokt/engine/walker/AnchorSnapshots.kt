// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.AnchorSnapshot
import dev.revokt.PlatformTrust
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.parse.PlatformRead
import dev.revokt.engine.preload.PreloadIndex
import okio.Buffer
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.io.ByteArrayInputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Objects
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.X509TrustManager

/**
 * Builds the anchor snapshot of one delegate and its [CandidateIndex] (spec §5.1 "Anchor snapshot", §4
 * `AnchorSnapshot`, §5.3): `platformTrust.anchors(delegate)`, that is `getAcceptedIssuers()`, each anchor read as its
 * `getEncoded()` ([PlatformRead]), then the index over those bytes under `platformTrust.canonicalSubject`, so a
 * `PlatformTrust` override relates certificates by its own name equality (§3).
 *
 * - **Fails loudly.** A throwing `getAcceptedIssuers()`, a null or empty anchor set, a null anchor, and a set none of
 *   whose anchors revokt parses (an index that could only answer `NO_ISSUER`) throw `IllegalStateException`. What a
 *   caller does with that is its own (§11's 0.2 row: `start()` succeeds and `Evaluator.evaluate` throws until an index
 *   exists). A fatal error ([isFatal]) is rethrown as it is.
 * - **An anchor whose `getEncoded()` throws** is left out: it has no bytes to read.
 * - **The snapshot:** `id` from a process-wide counter, `createdMillis` the caller's [nowMillis]; `anchors` every other
 *   anchor's bytes in the platform's order, duplicates and anchors revokt cannot parse kept (the index drops them);
 *   `sha256` over the distinct bytes, sorted as unsigned bytes and concatenated, so neither the platform's order nor a
 *   duplicate changes it.
 * - **The shipped roots** (spec §4.1): [ShippedRoots], read by a [build] when a policy has a condition, else when one
 *   first asks, and kept by [withPreload].
 * - **The preload set** (M2, spec §7.4 "The preload set"): [build] gives the index the published set it is passed,
 *   its `preloadGenerationId` naming it; [withPreload] republishes a snapshot's index with another set under a new id,
 *   its anchors as they are, read and parsed again never.
 */
@RevoktInternalApi
public object AnchorSnapshots {
    private val ids = AtomicLong()

    @Suppress("TooGenericExceptionCaught") // a delegate's getAcceptedIssuers() can throw anything; §5.1 makes it an ISE
    public fun build(
        platformTrust: PlatformTrust,
        delegate: X509TrustManager,
        nowMillis: Long,
        preload: PreloadIndex? = null,
        shippedRoots: ShippedRoots = ShippedRoots(platformTrust) { false },
    ): IndexedSnapshot {
        val certificates: List<X509Certificate>? =
            try {
                platformTrust.anchors(delegate)
            } catch (t: Throwable) {
                if (isFatal(t)) throw t
                restoreInterrupt(t)
                throw IllegalStateException("getAcceptedIssuers() threw; no anchor snapshot (spec §5.1)", t)
            }
        check(!certificates.isNullOrEmpty()) { "the delegate has no trust anchors; no anchor snapshot (spec §5.1)" }
        check(certificates.none { Objects.isNull(it) }) { "the delegate's anchor set holds a null; no anchor snapshot" }
        val encodings = certificates.mapNotNull { PlatformRead.encoded(it) }
        // The index build itself does not throw: an anchor the parser rejects is dropped, and a canonicaliser that
        // throws or returns null gives "no canonical match" (Cert.of).
        val index = CandidateIndex(encodings, platformTrust::canonicalSubject).withPreload(preload?.candidates)
        check(index.store.isNotEmpty()) {
            "none of the delegate's ${certificates.size} trust anchors parses; no anchor snapshot (spec §5.1)"
        }
        val snapshot =
            AnchorSnapshot
                .Builder()
                .id(ids.incrementAndGet())
                .sha256(digest(encodings.map { it.toByteString() }).toByteArray())
                .anchors(encodings)
                .createdMillis(nowMillis)
                .preloadGenerationId(preload?.generationId)
                .build()
        return IndexedSnapshot(snapshot, index, preload, shippedRoots.beside(index))
    }

    /**
     * [indexed] holding [preload] (spec §7.4 "The preload set"): [indexed] itself when it holds that set already, else
     * its anchors as they are, under a new `id` whose `preloadGenerationId` names [preload]'s generation (null: no set),
     * with its `sha256`, `anchors` and `createdMillis`, the time its anchors were read. Neither the delegate nor the
     * anchors' bytes are read again: the snapshot shares the anchors' bytes, and the index the parsed anchors and
     * [preload]'s candidates.
     */
    public fun withPreload(
        indexed: IndexedSnapshot,
        preload: PreloadIndex?,
    ): IndexedSnapshot {
        if (indexed.preload === preload) return indexed
        val current = indexed.snapshot
        val snapshot =
            AnchorSnapshot
                .Builder()
                .id(ids.incrementAndGet())
                .sha256(current.sha256)
                .anchorDers(current.anchorDers)
                .createdMillis(current.createdMillis)
                .preloadGenerationId(preload?.generationId)
                .build()
        return IndexedSnapshot(snapshot, indexed.index.withPreload(preload?.candidates), preload, indexed.shipped)
    }

    /**
     * [snapshot]'s anchors as certificates, from their `getEncoded()` bytes, in the snapshot's order: the anchors a plain
     * delegate's 3-arg return is cleaned against once the trust manager has a snapshot (`android.md` "Over a plain
     * delegate"). An encoding `CertificateFactory` rejects is left out.
     */
    public fun certificates(snapshot: AnchorSnapshot): List<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        return snapshot.anchorDers.mapNotNull { der ->
            try {
                factory.generateCertificate(ByteArrayInputStream(der.toByteArray())) as? X509Certificate
            } catch (
                // The snapshot kept an anchor the platform's factory cannot read again: it cleans nothing.
                @Suppress("SwallowedException") e: CertificateException,
            ) {
                null
            }
        }
    }

    /**
     * [snapshot]'s anchor list itself, an identity key: a republication with another preload set shares it
     * ([withPreload]), and a rebuild over the anchors read again does not.
     */
    public fun anchorMaterial(snapshot: AnchorSnapshot): List<Any> = snapshot.anchorDers

    /** SHA-256 of the distinct [ders], sorted as unsigned bytes and concatenated. */
    internal fun digest(ders: List<ByteString>): ByteString {
        val buffer = Buffer()
        ders.distinct().sorted().forEach { buffer.write(it) }
        return buffer.sha256()
    }
}
