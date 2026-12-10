// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

/**
 * `/revokt/denylist.json` texts for the tests (onecrl.md §3 "The artifact"): compact, the members in the job's order.
 * The inputs and every hash are made up; no real Chromium or webpki list data is committed with the loader (#525).
 */
internal object TestDenylist {
    /** Made-up inputs of the job's shape: a 40-hex commit, a 64-hex file hash, a version and a 64-hex checksum. */
    val INPUTS: String =
        "[" +
            """{"name":"chromium","commit":"${"0a".repeat(20)}","sha256":"${"5a".repeat(32)}"},""" +
            """{"name":"rustls-webpki","version":"0.0.0","cksum":"${"a5".repeat(32)}"}""" +
            "]"

    /** Three made-up entries, ascending. */
    val ENTRIES: List<String> = listOf("01".repeat(32), "7f".repeat(32), "fe".repeat(32))

    /** The file, each member's raw JSON text given. */
    fun raw(
        format: String = "1",
        date: String = "\"2026.12.07\"",
        inputs: String = INPUTS,
        spkiSha256: String,
    ): String = """{"denylistFormat":$format,"date":$date,"inputs":$inputs,"spkiSha256":$spkiSha256}"""

    /** The file over [spkiSha256], each written as a JSON string in the order given. */
    fun json(
        format: String = "1",
        date: String = "2026.12.07",
        spkiSha256: List<String> = ENTRIES,
    ): String = raw(format, "\"$date\"", INPUTS, spkiSha256.joinToString(",", "[", "]") { "\"$it\"" })
}
