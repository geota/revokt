// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.engine.parse.TestDer.tlv
import okio.Buffer

/**
 * Spec §9.1 target "the strict SCT list" (§5.6): [SctReader] answers for any input, never throws, and what it returns is
 * the whole input: the items, and the fields of each SCT that decodes, write back to the bytes read. The lax reader
 * CRLite uses ([SctList]) finds every item of a list this one accepts, up to the first that does not decode. With
 * `JAZZER_FUZZ` unset JUnit replays `SctReaderFuzzTestInputs/`; the nightly job runs it with `-max_len=65538`.
 */
class SctReaderFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun read(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val items = SctReader.read(data) ?: return
            check(items.isNotEmpty()) { "an empty list" }
            val written = Buffer()
            for (item in items) {
                written.writeShort(item.bytes.size).write(item.bytes)
                val sct = item.sct ?: continue
                check(write(sct) == item.bytes) { "the fields are not the item" }
                sct.hasLeafIndex()
                check(sct.isAfter(Long.MAX_VALUE) == (sct.timestamp < 0)) { "time" }
            }
            check(
                written.size == data.size - 2L &&
                    written.readByteString().toByteArray().contentEquals(data.copyOfRange(2, data.size)),
            ) {
                "the items are not the list"
            }
            val value = tlv(0x04, data)
            val lax = SctList.parse(value, Span(0, value.size), ParseContext()).orEmpty()
            val strict = items.takeWhile { it.sct != null }.map { Sct(it.sct!!.logId, it.sct.timestamp) }
            check(lax.take(strict.size) == strict) { "the lax reader misses an SCT" }
        }

        private fun write(sct: SignedSct) =
            Buffer()
                .writeByte(0)
                .write(sct.logId)
                .writeLong(sct.timestamp)
                .writeShort(sct.extensions.size)
                .write(sct.extensions)
                .writeByte(sct.hashAlgorithm)
                .writeByte(sct.signatureAlgorithm)
                .writeShort(sct.signature.size)
                .write(sct.signature)
                .readByteString()
    }
}
