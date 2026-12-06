// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.bench

import dev.revokt.AnchorSnapshot
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.IndexedSnapshot
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * The benchmarks' committed inputs (#146): the honest chains of revokt-engine's parser fixtures, copied in as resources
 * by the `benchmarkInputs` task, and the running JDK's default trust store as the anchor snapshot, which is what a JVM
 * `Revokt` snapshots from its default delegate (spec §5.1 "Anchor snapshot").
 */
internal object BenchInputs {
    /** 2026-11-01T00:00:00Z: inside every honest chain's validity, and after every SCT in it. */
    const val NOW: Long = 1_793_491_200_000L

    /** The honest chains, by host; each is `<host>-1.der` (the leaf) onwards, as the server presented it. */
    val CHAINS: List<String> = listOf("github.com", "letsencrypt.org", "www.google.com", "www.mozilla.org")

    private const val ROOT = "/dev/revokt/bench"

    /** The bytes of the resource at [path] under the benchmarks' root. */
    fun resource(path: String): ByteArray =
        checkNotNull(BenchInputs::class.java.getResourceAsStream("$ROOT/$path")) { "no benchmark input $path" }
            .use { it.readBytes() }

    /** The presented chain for [host], leaf first. */
    fun chain(host: String): List<ByteArray> =
        generateSequence(1) { it + 1 }
            .map { BenchInputs::class.java.getResourceAsStream("$ROOT/chains/$host-$it.der") }
            .takeWhile { it != null }
            .map { stream -> checkNotNull(stream).use { it.readBytes() } }
            .toList()
            .also { check(it.isNotEmpty()) { "no chain for $host" } }

    /** [chain] as the platform's certificates, as a trust manager receives them. */
    fun certificates(chain: List<ByteArray>): Array<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        return chain.map { factory.generateCertificate(ByteArrayInputStream(it)) as X509Certificate }.toTypedArray()
    }

    /** The running JDK's default trust anchors, `getAcceptedIssuers()` of its default trust manager. */
    fun platformAnchors(): List<ByteArray> {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        val delegate = factory.trustManagers.filterIsInstance<X509TrustManager>().first()
        return delegate.acceptedIssuers.map { it.encoded }
    }

    /**
     * The snapshot of [anchors] and its candidate index (spec §5.1 decision step 1). Its `sha256` is a placeholder: only
     * the PKIX fallback's memo reads it, and the benchmarks run without a fallback, as an honest chain never needs one.
     */
    fun indexed(anchors: List<ByteArray>): IndexedSnapshot {
        val snapshot =
            AnchorSnapshot
                .Builder()
                .id(1)
                .sha256(ByteArray(SHA256_BYTES))
                .anchors(anchors)
                .createdMillis(NOW)
                .build()
        return IndexedSnapshot(snapshot, CandidateIndex(anchors))
    }

    private const val SHA256_BYTES = 32
}
