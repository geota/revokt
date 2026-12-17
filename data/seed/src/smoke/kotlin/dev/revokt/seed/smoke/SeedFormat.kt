// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.seed.smoke

/**
 * The top-level `seedFormat` member of [json], a `seed.json` header (seed-archive.md "`seed.json`"), as a plain decimal
 * integer: null when [json] is not one object, the member is absent or repeated at the top level, or its value is not
 * an integer (`2.5`, `"2"`, `2e0`). Members nested in another object or array are skipped, whatever they name. A
 * scanner, not a parser: the smoke class path has no JSON library, and the loader checks the header in full.
 */
public fun seedFormatOf(json: String): Int? {
    val text = json.trim()
    if (!text.startsWith("{") || !text.endsWith("}")) return null
    return HeaderScan(text).seedFormat()
}

/** One pass over [text], tracking the nesting depth and skipping strings. */
private class HeaderScan(
    private val text: String,
) {
    private var depth = 0
    private var at = 0
    private val values = ArrayList<Int?>()

    fun seedFormat(): Int? {
        while (at < text.length) {
            when (text[at]) {
                '"' -> if (!string()) return null
                '{', '[' -> depth++
                '}', ']' -> depth--
            }
            at++
        }
        return values.singleOrNull().takeIf { depth == 0 }
    }

    /** The string opening at [at], past which [at] moves; a top-level `seedFormat` member's value is read. */
    private fun string(): Boolean {
        val end = stringEnd() ?: return false
        val name = text.substring(at + 1, end)
        at = end
        if (depth != 1 || name != "seedFormat") return true
        val value = VALUE.matchAt(text, end + 1) ?: return true
        values += value.groupValues[1].toIntOrNull()
        // The terminator is scanned next, so a closing brace still lowers the depth.
        at = checkNotNull(value.groups[2]).range.first - 1
        return true
    }

    /** The index of the quote that closes the string opening at [at], or null when it never closes. */
    private fun stringEnd(): Int? {
        var i = at + 1
        while (i < text.length) {
            when (text[i]) {
                '\\' -> i++
                '"' -> return i
            }
            i++
        }
        return null
    }

    private companion object {
        /** A member's colon, then a plain integer value and its terminator; anything else is no format. */
        val VALUE = Regex("""\s*:\s*(-?\d+)\s*([,}])""")
    }
}
