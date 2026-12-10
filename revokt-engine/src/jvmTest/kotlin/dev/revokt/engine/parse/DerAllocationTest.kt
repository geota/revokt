// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.engine.AllocationBudget
import dev.revokt.engine.parse.producer.ProducerCorpus
import java.io.File
import kotlin.test.Test
import kotlin.test.assertIs

/**
 * Spec §6.5's DER budget (#114): a certificate parse, a rejection included, allocates at most 2·len + 64 KiB,
 * measured on the second decode on the same thread, after the [AllocationBudget] warm-up, on every committed
 * `CertificateParserFuzzTest` input and on the parser corpus ([ProducerCorpus], which holds the large corpus too
 * when the run has one: the corpus tier). The parser keeps nothing across calls, so each measured parse carries
 * every buffer it uses.
 */
class DerAllocationTest {
    private val budget =
        AllocationBudget(
            accepted = { assertIs<CertificateParse.Parsed>(CertificateParser.parse(ProducerCorpus.resource(WARM_UP))) },
            rejected = { assertIs<CertificateParse.Failed>(CertificateParser.parse(byteArrayOf(0x30))) },
        )

    private fun measure(
        name: String,
        input: ByteArray,
    ): AllocationBudget.Measured {
        budget.warmUp()
        CertificateParser.parse(input)
        val (_, bytes) = budget.allocated { CertificateParser.parse(input) }
        return AllocationBudget.Measured(name, input.size, bytes, 2L * input.size + DER_CONSTANT)
    }

    /** The worst excess over the linear term, captured in the test report. */
    private fun report(results: List<AllocationBudget.Measured>) {
        val worst = results.maxBy { it.bytes - 2L * it.len }
        println("DER allocation: max(allocated − 2·len): ${worst.bytes - 2L * worst.len} B ($worst)")
    }

    @Test
    fun `every committed fuzz and parser corpus input stays within 2·len + 64 KiB`() {
        AllocationBudget.assumeSupported()
        val dir = File(checkNotNull(javaClass.getResource("CertificateParserFuzzTestInputs")).toURI())
        val fuzz = checkNotNull(dir.listFiles()).sortedBy { it.name }.map { "fuzz/${it.name}" to it.readBytes() }
        val corpus = ProducerCorpus.inputs
        check(fuzz.isNotEmpty() && corpus.isNotEmpty())
        val results =
            fuzz.map { (name, der) -> measure(name, der) } + corpus.map { measure("corpus/${it.name}", it.der) }
        println("DER allocation: ${fuzz.size} fuzz inputs and ${corpus.size} parser corpus inputs")
        report(results)
        AllocationBudget.assertWithin("DER", results)
    }

    private companion object {
        const val DER_CONSTANT: Long = 64L * 1024
        const val WARM_UP = "certs/letsencrypt.org-1.der"
    }
}
