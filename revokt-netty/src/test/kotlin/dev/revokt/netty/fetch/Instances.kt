// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.netty.fetch

import dev.revokt.CrliteChannel
import dev.revokt.DistrustCondition
import dev.revokt.Enforcement
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.jsse.Revokt
import java.io.File

/** No required dataset, so no `NO_DATA` and an `ENFORCE` start validates. */
internal val ACCEPTING: RevoktPolicy =
    RevoktPolicy.DEFAULT
        .newBuilder()
        .requiredDatasets(emptySet())
        .build()

/** [ACCEPTING] with the condition `host.dns == [host]`. */
internal fun refusingHost(host: String): RevoktPolicy =
    ACCEPTING
        .newBuilder()
        .distrustWhen(
            DistrustCondition.parse(
                """{"conditionFormat":1,"facts":1,"expression":"one host",""" +
                    """"axes":{"host.dns":[["$host"]]},"distrusts":"8"}""",
            ),
        ).build()

/** An enforcing instance under [policy], which judges the test CA's chains with the default verifier. */
internal fun instance(policy: RevoktPolicy = ACCEPTING): Revokt = builder(policy).build()

/**
 * An enforcing instance that rejects every certificate: its verifier verifies no signature, without the PKIX fallback, so
 * the honest chain the platform accepts is `NO_ISSUER(PLATFORM_ONLY)`, which `STRICT` rejects. That stands for a revoked
 * leaf, since no adapter test installs a generation (the `REVOKED` verdict itself is `HandshakeEvaluationTest`'s).
 */
internal fun rejecting(): Revokt =
    builder(
        RevoktPolicy.STRICT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build(),
    ).signatureVerifier(NothingVerifies).pkixFallback(false).build()

private fun builder(policy: RevoktPolicy): Revokt.Builder =
    Revokt
        .builder()
        .channel(CrliteChannel.COMPAT)
        .seed(SeedSource.none())
        .enforcement(Enforcement.ENFORCE)
        .policy(policy)

private object NothingVerifies : SignatureVerifier {
    override fun verify(
        sigAlg: ByteArray,
        spki: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): VerifyResult = VerifyResult.INVALID

    override fun unsupportedOids(): Set<String> = emptySet()
}

/** revokt's own exception among [t] and its causes. */
internal fun revoktCause(t: Throwable?): RevoktCertificateException? =
    generateSequence(t) { it.cause }.filterIsInstance<RevoktCertificateException>().firstOrNull()

/**
 * [block] with the JVM's default trust store set to one holding the test CA alone, the properties restored after.
 * SunJSSE reads them each time a default `TrustManagerFactory` is initialised.
 */
internal fun <T> withTestCaAsPlatformTrust(
    dir: File,
    block: () -> T,
): T {
    val file = File(dir, "platform.p12").also { TestPki.trustStore(it) }
    val values =
        mapOf(
            "javax.net.ssl.trustStore" to file.absolutePath,
            "javax.net.ssl.trustStoreType" to "PKCS12",
            "javax.net.ssl.trustStorePassword" to TestPki.TRUST_STORE_PASSWORD,
        )
    val saved = values.keys.associateWith { System.getProperty(it) }
    try {
        values.forEach { (k, v) -> System.setProperty(k, v) }
        return block()
    } finally {
        saved.forEach { (k, v) -> if (v == null) System.clearProperty(k) else System.setProperty(k, v) }
    }
}
