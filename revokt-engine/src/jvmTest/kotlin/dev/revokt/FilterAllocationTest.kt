// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.clubcard.api.ClubcardFilters
import dev.revokt.clubcard.api.ClubcardFormatException
import dev.revokt.engine.AllocationBudget
import java.io.File
import kotlin.test.Test
import kotlin.test.assertFailsWith

/**
 * Spec §6.5's filter budget (#114): decoding a filter, v3 or v4, a rejected one included, allocates at most
 * len + 1 MiB + entries × 128 B, `entries` the filter's index entry count (0 for a filter that does not decode).
 * Measured as [AllocationBudget] states, directly through [ClubcardFilters.decode] on the in-memory bytes; the
 * input copy in prepare belongs to the install-time peak's "one body", not decoder allocation.
 * Inputs: every committed `ClubcardDecoderFuzzTest` input and every `corpus/clubcard` filter.
 */
@OptIn(dev.revokt.clubcard.RevoktInternalApi::class)
class FilterAllocationTest {
    private val budget =
        AllocationBudget(
            accepted = {
                for (path in listOf("synthetic/synthetic.v3.filter", "synthetic/synthetic.v4.filter")) {
                    ClubcardFilters.decode(ClubcardCorpus.file(path).readBytes())
                }
            },
            rejected = { assertFailsWith<ClubcardFormatException> { ClubcardFilters.decode(byteArrayOf()) } },
        )

    private fun measure(
        name: String,
        filter: ByteArray,
    ): AllocationBudget.Measured {
        val (decoded, bytes) =
            budget.allocated {
                try {
                    ClubcardFilters.decode(filter)
                } catch (_: ClubcardFormatException) {
                    // A declared rejection is a result; its allocation counts too.
                    null
                }
            }
        return AllocationBudget.Measured(
            name,
            filter.size,
            bytes,
            filter.size + MIB + (decoded?.index?.size ?: 0) * ENTRY,
        )
    }

    private fun check(
        sweep: String,
        inputs: List<Pair<String, ByteArray>>,
    ) {
        check(inputs.isNotEmpty()) { "no inputs for $sweep" }
        val results = inputs.map { (name, filter) -> measure(name, filter) }
        val worst = results.maxBy { it.bytes.toDouble() / it.bound }
        println(
            "Filter allocation ($sweep): ${results.size} inputs; max allocated/budget: %.4f ($worst)".format(
                worst.bytes.toDouble() / worst.bound,
            ),
        )
        AllocationBudget.assertWithin("filter ($sweep)", results)
    }

    @Test
    fun `every committed decoder fuzz input stays within len + 1 MiB + entries × 128 B`() {
        AllocationBudget.assumeSupported()
        val root = ClubcardCorpus.dir.parentFile.parentFile
        val dir = File(root, FUZZ_INPUTS).also { check(it.isDirectory) { "missing $it" } }
        val inputs = checkNotNull(dir.listFiles()).sortedBy { it.name }.map { "fuzz/${it.name}" to it.readBytes() }
        check("ClubcardDecoderFuzzTestInputs", inputs)
    }

    @Test
    fun `every corpus filter stays within len + 1 MiB + entries × 128 B`() {
        AllocationBudget.assumeSupported()
        val inputs =
            ClubcardCorpus.dir
                .walkTopDown()
                .filter { it.isFile && it.name != "record.json" && it.name != "goldens.tsv" }
                .sortedBy { it.path }
                .map { it.relativeTo(ClubcardCorpus.dir).path to it.readBytes() }
                .toList()
        check("corpus/clubcard", inputs)
    }

    private companion object {
        const val MIB = 1L shl 20
        const val ENTRY = 128L
        const val FUZZ_INPUTS =
            "revokt-clubcard/src/jvmTest/resources/dev/revokt/clubcard/api/ClubcardDecoderFuzzTestInputs"
    }
}
