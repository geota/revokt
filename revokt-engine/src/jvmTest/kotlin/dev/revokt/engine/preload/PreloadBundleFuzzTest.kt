// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.preload

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.RevoktLimits
import dev.revokt.engine.seed.parse.TestZip
import okio.ByteString.Companion.toByteString

/**
 * Spec §9.1, the intermediates bundle's adapter (§7.4 "The bundle", [PreloadBundle]) over the shared zip reader: over
 * any bytes as a bundle, with records signing a few fixed bodies, the read either refuses them ([PreloadBundle.
 * BundleUnreadable]) or gives only entries named exactly a record's `id` whose bytes have that record's signed size and
 * SHA-256, never anything else and never another exception. Then the input, split at its zero bytes, is a bundle of one
 * entry per body (stored or deflated by the input's parity), each with an unread `.meta.json`: every record that signs
 * its body is given its body exactly once, and a record signing another hash or another size is given nothing. With
 * `JAZZER_FUZZ` unset JUnit replays `PreloadBundleFuzzTestInputs/`; the nightly job runs it with `-max_len=16777217`,
 * `MAX_FILTER_BYTES` + 1.
 */
class PreloadBundleFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun read(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private val limits = PreloadBundle.limits(RevoktLimits.MAX_PRELOAD_RECORDS, RevoktLimits.MAX_FILTER_BYTES)

        private fun record(
            id: String,
            body: ByteArray,
            size: Long = body.size.toLong(),
        ) = PreloadRecord(id, body.toByteString().sha256(), size, "$id.pem")

        private val fixed =
            listOf(record("a", byteArrayOf(1)), record("b", ByteArray(0)), record("c", byteArrayOf(0, 0)))

        /** What [PreloadBundle.read] gives for [bundle] and [records], or null when it is unreadable. */
        private fun given(
            bundle: ByteArray,
            records: List<PreloadRecord>,
        ): List<Pair<PreloadRecord, ByteArray>>? {
            val out = ArrayList<Pair<PreloadRecord, ByteArray>>()
            return try {
                PreloadBundle.read(bundle.toByteString(), records, limits) { r, data -> out += r to data }
                out
            } catch (_: PreloadBundle.BundleUnreadable) {
                null
            }
        }

        private fun matches(
            r: PreloadRecord,
            data: ByteArray,
        ): Boolean = data.size.toLong() == r.size && data.toByteString().sha256() == r.sha256

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            given(data, fixed)?.forEach { (r, bytes) ->
                check(r in fixed && matches(r, bytes)) { "gave ${r.id} bytes that its signed record does not sign" }
            }

            val bodies =
                data
                    .toList()
                    .fold(mutableListOf(mutableListOf<Byte>())) { acc, b ->
                        if (b == 0.toByte()) acc += mutableListOf<Byte>() else acc.last() += b
                        acc
                    }.map { it.toByteArray() }
                    .take(64)
            val zip = TestZip()
            for ((i, body) in bodies.withIndex()) {
                zip.add("r$i", body, if (data.size % 2 == 0) TestZip.STORED else TestZip.DEFLATED)
                zip.add("r$i.meta.json", "{}".encodeToByteArray(), TestZip.STORED)
            }
            // Even records sign their body; odd ones another size or another hash.
            val records =
                bodies.mapIndexed { i, body ->
                    when {
                        i % 2 == 0 -> {
                            record("r$i", body)
                        }

                        i % 4 == 1 -> {
                            record("r$i", body, body.size + 1L)
                        }

                        else -> {
                            record(
                                "r$i",
                                body + byteArrayOf(1),
                            ).let { PreloadRecord(it.id, it.sha256, body.size.toLong(), it.location) }
                        }
                    }
                }
            val read = checkNotNull(given(zip.bytes(), records)) { "a well-formed bundle is unreadable" }
            val expected = records.filterIndexed { i, _ -> i % 2 == 0 }.map { it.id }
            check(read.map { it.first.id } == expected) { "gave ${read.map { it.first.id }}, expected $expected" }
            for ((r, bytes) in read) {
                check(
                    bytes.contentEquals(bodies[r.id.drop(1).toInt()]),
                ) { "${r.id} reads otherwise" }
            }
        }
    }
}
