// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.distrust.DistrustFile
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.lruMap
import dev.revokt.verify.JcaSignatureVerifier
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * docs/design/distrust.md §5's one live case, over the real certificates: SSL.com TLS RSA Root CA 2022, cross-signed by
 * the dated Entrust G2, on a store that has Entrust G2 and not the new root, as Android 14's has. The certificates are
 * CCADB's (`evaluate/certs/oldstore`, docs/dev/corpus.md); an issuing CA stands for the leaf, with a date before it was
 * issued.
 */
class DistrustOldStoreTest {
    private val leaf = der("sslcom-transit-r2")
    private val byEntrust = der("sslcom-2022-by-entrust")
    private val bySslCom = der("sslcom-2022-by-sslcom")
    private val entrust = der("entrust-g2")
    private val store = listOf(entrust, der("sslcom-rsa"))
    private val verifier = JcaSignatureVerifier()

    /** Entrust G2 trusted up to 2022-10-01, three weeks before [leaf] was issued. */
    private val dated: GenerationSnapshot =
        layers().let {
            val key = WalkerCerts.cert(entrust).spkiHash.hex()
            val file =
                DistrustFile.parse(
                    """{"distrustFormat":1,"date":"2027.01.04","inputs":[],"anchors":[{"spkiSha256":"$key","distrustAfter":1664582400}]}"""
                        .encodeToByteArray(),
                )
            GenerationSnapshot(it.generationEpoch, it.datasets + (Dataset.DISTRUST_AFTER to file.generation()))
        }

    private fun evaluate(
        presented: List<ByteArray>,
        preload: List<ByteArray>,
    ): Verdict {
        val index = CandidateIndex(store, preload = preload)
        val run =
            Run(presented, RevoktPolicy.DEFAULT, dated, StubEngine.always(CrliteQueryResult.NOT_REVOKED)) { now ->
                val memo = RevoktLimits.CROSS_CALL_MEMO_ENTRIES
                val context =
                    DecideContext(verifier, verifier.unsupportedOids(), lruMap(memo), null, now, platformOnly = false)
                decide(presented, index, WalkerHarness.snapshot(store), context)
            }
        return run.evaluate().verdict
    }

    @Test
    fun `the preload's other certificate of the root lifts the hit`() {
        val v = assertIs<Verdict.Accepted>(evaluate(listOf(leaf, byEntrust), listOf(bySslCom)))
        assertEquals(emptySet(), v.firedRules)
    }

    @Test
    fun `so does the server's own, and without either the dated root is all there is`() {
        assertEquals(emptySet(), evaluate(listOf(leaf, byEntrust, bySslCom), emptyList()).firedRules)
        val v = assertIs<Verdict.Rejected>(evaluate(listOf(leaf, byEntrust), emptyList()))
        assertEquals(setOf(Rule.DISTRUST_AFTER), v.firedRules)
    }

    private fun der(name: String): ByteArray {
        val path = "/dev/revokt/engine/evaluate/certs/oldstore/$name.der"
        return checkNotNull(javaClass.getResourceAsStream(path)) { "missing fixture $path" }.use { it.readBytes() }
    }
}
