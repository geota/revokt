// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.upki

import dev.revokt.CrliteQuery
import dev.revokt.RevoktInternalApi
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

/**
 * The `revokt-oracle` CLI (native/revokt-oracle, `-Drevokt.oracle`, built by `buildRevoktOracle`) over
 * `clubcard-crlite` 0.6.2, as the cross-engine suite uses it (test-plan.md §9.3): `transcode` re-encodes a filter as v4
 * (a bare `to_bytes(V4)`, leg (iii)), and `goldens` gives `clubcard-crlite`'s status for each query against one filter,
 * the oracle of the finer split of the non-answer class.
 */
internal class RevoktOracle(
    private val binary: Path,
    private val work: Path,
) {
    /** [filter] re-encoded as v4 by `revokt-oracle transcode`. */
    fun transcode(filter: ByteArray): ByteArray {
        val input = Files.createTempFile(work, "transcode", ".in")
        val output = Files.createTempFile(work, "transcode", ".v4")
        Files.write(input, filter)
        run("transcode", input.toString(), output.toString())
        return Files.readAllBytes(output)
    }

    /**
     * `clubcard-crlite`'s status (`Good`, `Revoked`, `NotCovered` or `NotEnrolled`) for each of [queries] against
     * [filter], in order.
     */
    fun statuses(
        filter: ByteArray,
        queries: List<CrliteQuery>,
    ): List<String> {
        val input = Files.createTempFile(work, "filter", ".bin")
        val rows = Files.createTempFile(work, "queries", ".tsv")
        val output = Files.createTempFile(work, "goldens", ".tsv")
        Files.write(input, filter)
        Files.newBufferedWriter(rows).use { w ->
            for (q in queries) {
                val scts = q.scts.joinToString(",") { "${it.logId.toHexString()}:${it.timestampMillis.toULong()}" }
                w.write("${q.issuerSpkiHash.toHexString()}\t${q.serial.toHexString()}\t$scts\n")
            }
        }
        run("goldens", input.toString(), rows.toString(), output.toString())
        val statuses = Files.readAllLines(output).filter { it.isNotEmpty() }.map { it.substringAfterLast('\t') }
        check(statuses.size == queries.size) { "revokt-oracle goldens: ${statuses.size} rows for ${queries.size}" }
        return statuses
    }

    private fun run(vararg args: String) {
        val log = Files.createTempFile(work, "oracle", ".log")
        val process =
            ProcessBuilder(listOf(binary.toString()) + args)
                .redirectErrorStream(true)
                .redirectOutput(log.toFile())
                .start()
        check(process.waitFor(TIMEOUT_MINUTES, TimeUnit.MINUTES)) {
            process.destroyForcibly()
            "revokt-oracle ${args.first()} did not finish in $TIMEOUT_MINUTES minutes"
        }
        check(process.exitValue() == 0) {
            "revokt-oracle ${args.first()} exited ${process.exitValue()}: ${Files.readString(log)}"
        }
    }

    private companion object {
        const val TIMEOUT_MINUTES = 10L
    }
}
