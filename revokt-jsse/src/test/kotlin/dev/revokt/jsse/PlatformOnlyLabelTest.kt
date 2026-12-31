// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.Exemption
import dev.revokt.FallbackReason
import dev.revokt.Finding
import dev.revokt.LogLevel
import dev.revokt.NoIssuerReason
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.and
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.Honest
import dev.revokt.testing.SymOids
import dev.revokt.testing.SymVerifier
import org.junit.jupiter.api.Timeout
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Walker rows (ak) and (al) on the trust-manager binding and `Revokt.evaluate` (spec §5.1 decision step 6): the platform
 * accepted the chain, so every label a server can steer is `NO_ISSUER(PLATFORM_ONLY)`, with the walker's reason kept on
 * the `DEBUG` line's detail and the probe-listed OID in an `UnsupportedAlgorithm(outcomeDepended = false)`. The
 * walker-only harness's columns are `UnsupportedAlgorithmLabelTest`'s (revokt-engine). The delegate accepts every chain,
 * the verifier is revokt-testing's [SymVerifier] over the row's links, and the PKIX fallback, which knows none of these
 * algorithms, fails where it is enabled.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class PlatformOnlyLabelTest {
    private val opened = ArrayList<Revokt>()
    private val debug = CopyOnWriteArrayList<String>()

    @AfterTest
    fun closeAll() {
        opened.forEach { it.close() }
    }

    private val h = Honest()

    private fun x509(c: FixtureCert): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(c.der.inputStream()) as X509Certificate

    private class Case(
        val name: String,
        val chain: List<FixtureCert>,
        val walkerReason: NoIssuerReason,
        val recorded: Boolean,
    )

    /** `STRICT` without data, so `NO_ISSUER` alone fires. */
    private val strict: RevoktPolicy =
        RevoktPolicy.STRICT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    private val exempting: RevoktPolicy =
        strict
            .newBuilder()
            .exempt(Rule.NO_ISSUER, Exemption.hostSuffixIn(listOf("example")) and Exemption.platformOnly())
            .build()

    private fun started(
        policy: RevoktPolicy,
        fallback: Boolean,
    ): Revokt =
        bare()
            .enforcement(Enforcement.ENFORCE)
            .policy(policy)
            .revocationEngine(StubEngine())
            .signatureVerifier(SymVerifier(h.w.ok, SymOids.UNSUPPORTED))
            .pkixFallback(fallback)
            .logger(RevoktLogger { level, message, _ -> if (level == LogLevel.DEBUG) debug += message })
            .also { it.platformTrust = AcceptingPlainTrust(listOf(x509(h.root))) }
            .build()
            .also { opened += it }
            .also { it.start() }

    /** [v] is `NO_ISSUER(PLATFORM_ONLY)` with [c]'s walker reason and OID, the fallback [notUsed]. */
    private fun assertPlatformOnly(
        c: Case,
        v: Verdict,
        line: String,
        notUsed: FallbackReason,
        at: String,
    ) {
        assertEquals(PathStatus.NO_ISSUER, v.path.status, at)
        assertEquals(PathReason.PLATFORM_ONLY, v.path.reason, at)
        assertEquals(setOf(Rule.NO_ISSUER), v.firedRules, at)
        assertTrue("walkerReason=${c.walkerReason}," in line, "$at: $line")
        assertEquals(
            if (c.recorded) listOf(SymOids.UNSUPPORTED_SIGNATURE to false) else emptyList(),
            v.findings.filterIsInstance<Finding.UnsupportedAlgorithm>().map { it.oid to it.outcomeDepended },
            at,
        )
        assertEquals(
            listOf(notUsed),
            v.findings.filterIsInstance<Finding.FallbackNotUsed>().map { it.reason },
            at,
        )
    }

    private fun check(cases: List<Case>) {
        for ((fallback, notUsed) in listOf(true to FallbackReason.FAILED, false to FallbackReason.DISABLED)) {
            val rejecting = started(strict, fallback)
            val exempted = started(exempting, fallback)
            for (c in cases) {
                val chain = c.chain.map(::x509)
                val at = "${c.name}, $notUsed"

                fun line(evaluate: () -> Verdict): Pair<Verdict, String> {
                    debug.clear()
                    val v = evaluate()
                    return v to debug.single { "walkerReason=" in it }
                }
                val manager = rejecting.trustManager
                val (bound, boundLine) =
                    line {
                        val e =
                            assertFailsWith<RevoktCertificateException>(at) {
                                manager.checkServerTrusted(chain.toTypedArray(), "UNKNOWN", HOST)
                            }
                        assertNotNull(e.verdict, at)
                    }
                assertPlatformOnly(c, bound, boundLine, notUsed, "$at, trust manager")
                val (evaluated, evaluatedLine) = line { rejecting.evaluate(chain, HOST) }
                assertIs<Verdict.Rejected>(evaluated, at)
                assertPlatformOnly(c, evaluated, evaluatedLine, notUsed, "$at, evaluate")

                // hostSuffixIn and platformOnly accepts it on both; the trust manager returns rather than throws.
                exempted.trustManager.checkServerTrusted(chain.toTypedArray(), "UNKNOWN", HOST)
                val (accepted, acceptedLine) = line { exempted.evaluate(chain, HOST) }
                assertIs<Verdict.Accepted>(accepted, at)
                assertPlatformOnly(c, accepted, acceptedLine, notUsed, "$at, exempted")
                assertEquals(
                    listOf(Rule.NO_ISSUER),
                    accepted.findings.filterIsInstance<Finding.Exempted>().map { it.rule },
                    at,
                )
            }
        }
    }

    @Test
    fun `walker (ak) every label is NO_ISSUER(PLATFORM_ONLY) on a binding, and one exemption accepts each`() {
        fun listed(label: String) =
            h.w.cert(label, h.intermediate.subject, h.w.name("Nowhere"), sigOid = SymOids.UNSUPPORTED_SIGNATURE)
        val d = listed("D").also { h.w.verifies(h.leaf, it.key) }
        val j = listed("J")
        check(
            listOf(
                Case("[L]", listOf(h.leaf), NoIssuerReason.NO_CANDIDATE, recorded = false),
                Case("[L, D]", listOf(h.leaf, d), NoIssuerReason.UNANCHORED, recorded = true),
                Case("[L, J]", listOf(h.leaf, j), NoIssuerReason.ALL_CANDIDATES_INVALID, recorded = true),
            ),
        )
    }

    @Test
    fun `walker (al) a leaf with a probe-listed OID is NO_ISSUER(PLATFORM_ONLY) on a binding, alone or with I`() {
        val leaf2 =
            h.w.cert(
                "L2",
                h.w.name("leaf.example"),
                h.intermediate.subject,
                h.w.leafKey(),
                h.intermediate.key,
                SymOids.UNSUPPORTED_SIGNATURE,
            )
        check(
            listOf(
                Case("[L2]", listOf(leaf2), NoIssuerReason.NO_CANDIDATE, recorded = false),
                Case("[L2, I]", listOf(leaf2, h.intermediate), NoIssuerReason.ALL_CANDIDATES_INVALID, recorded = true),
            ),
        )
    }

    private companion object {
        const val HOST = "leaf.example"
    }
}
