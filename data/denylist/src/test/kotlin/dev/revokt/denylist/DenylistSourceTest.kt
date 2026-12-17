// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail as testFail

/**
 * onecrl.md §3 "What it holds" and fixture (dl3), the strict reading of Chromium's `.inc` by its whole-line grammar
 * (B173). `DenylistJobTest` runs the job over the recorded inputs, webpki's pin included; this class holds the
 * reading's refusals.
 */
class DenylistSourceTest {
    private fun fails(
        says: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (e: DenylistJobException) {
            assertTrue(says in e.message.orEmpty(), "'$says' not in '${e.message}'")
            return
        }
        testFail("the job did not fail ($says)")
    }

    @Test
    fun `data-path (dl3) kSPKIBlockList is read only in today's shape, line by line`() {
        val row = (0 until 32).joinToString(", ") { "0x%02x".format(it) }
        val head = "static constexpr uint8_t\n    kSPKIBlockList[][crypto::hash::kSha256Size] = {\n"

        fun inc(body: String) = "// A header.\n$head$body\n};\n".encodeToByteArray()

        fun read(text: String) = Chromium.blockList(text.encodeToByteArray())
        assertEquals(2, Chromium.blockList(inc("    // a.pem\n    {$row},\n    {$row}")).size)
        assertEquals(1, Chromium.blockList(inc("{$row,},")).size)
        assertEquals(
            1,
            read("static constexpr uint8_t kSPKIBlockList[][crypto::hash::kSha256Size] = {\n{$row}\n};").size,
        )
        fails("has 31 bytes") { Chromium.blockList(inc("{${(0 until 31).joinToString(", ") { "0x00" }}}")) }
        fails("has 33 bytes") { Chromium.blockList(inc("{$row, 0x00}")) }
        fails("is empty") { read("$head};\n") }
        fails("line 4 is not a line of the list grammar") { Chromium.blockList(inc("")) }
        fails("kSPKIBlockList is not declared") {
            read("static constexpr uint8_t kKnownInterceptionList[][crypto::hash::kSha256Size] = {\n{$row}\n};")
        }
        fails("is declared twice") { Chromium.blockList(inc("{$row}") + inc("{$row}")) }
        fails("has no closing line") {
            Chromium.blockList(inc("{$row}").decodeToString().substringBefore("};").encodeToByteArray())
        }
        fails("is not UTF-8") { Chromium.blockList(inc("{$row}") + byteArrayOf(0xff.toByte())) }
        // Anything the grammar does not model fails, wherever it is: a comment that hides the list, a block comment,
        // a preprocessor line, a raw string, a macro, another dimension or list, a namespace, upper-case hex.
        fails("kSPKIBlockList is not declared") {
            read("// static constexpr uint8_t kSPKIBlockList[][crypto::hash::kSha256Size] = {{$row}};")
        }
        for (
        (what, text) in listOf(
            "block comment" to "/* x */\n" + inc("{$row}").decodeToString(),
            "block comment inside" to inc("/* {$row} */ {$row}").decodeToString(),
            "#if" to "#if 0\n" + inc("{$row}").decodeToString() + "#endif\n",
            "#define" to "#define kSPKIBlockList kOther\n" + inc("{$row}").decodeToString(),
            "raw string" to "const char* s = R\"(\n" + inc("{$row}").decodeToString() + ")\";\n",
            "dimension 64" to inc("{$row}").decodeToString().replace("kSha256Size", "kSha512Size"),
            "literal dimension" to inc("{$row}").decodeToString().replace("[crypto::hash::kSha256Size]", "[32]"),
            "another list" to inc("{$row}").decodeToString().replace("kSPKIBlockList", "kOtherList"),
            "namespace" to "namespace net {\n" + inc("{$row}").decodeToString() + "}\n",
            "upper-case hex" to inc("{${row.replace("0x0a", "0x0A")}}").decodeToString(),
            "a byte with three digits" to inc("{${row.replaceFirst("0x00", "0x000")}}").decodeToString(),
            "a byte without 0x" to inc("{${row.replaceFirst("0x00", "00")}}").decodeToString(),
            "a comment after a row" to inc("{$row} // x").decodeToString(),
        )
        ) {
            assertTrue(what.isNotEmpty())
            fails("is not a line of the list grammar") { read(text) }
        }
        fails("byte-order mark") { read("\uFEFF" + inc("{$row}").decodeToString()) }
        fails("carriage return") { read(inc("{$row}").decodeToString().replace("\n", "\r\n")) }
        // Clang splices a backslash and the line break after it, trailing spaces included: in a comment that hides
        // the next row from the compiler. No backslash is allowed anywhere.
        fails("holds a backslash") { read("// a spliced comment \\\n" + inc("{$row}").decodeToString()) }
        fails("holds a backslash") { Chromium.blockList(inc("    // a.pem \\   \n    {$row},\n    {$row}")) }
        fails("holds a backslash") {
            Chromium.blockList(inc("{$row} ").decodeToString().replace("0x1f", "0x1f\\").encodeToByteArray())
        }
        val interception =
            "static constexpr uint8_t kKnownInterceptionList[][crypto::hash::kSha256Size] = {\n{$row}\n};\n"
        fails("Chromium's kKnownInterceptionList is declared twice") {
            read(inc("{$row}").decodeToString() + interception + interception)
        }
    }
}
