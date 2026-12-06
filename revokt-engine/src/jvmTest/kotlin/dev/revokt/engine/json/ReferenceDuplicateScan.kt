// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.json

/**
 * The duplicate-key class's own check (#100, [CanonicalJsonDifferential]): whether a JSON text has an object with two
 * members whose names are equal after unescaping. It shares no code with revokt's parser or [JsonObject], so a
 * duplicate that revokt wrongly reports is not admitted on revokt's word. It reads a text `canonical_json` accepted, so
 * well-formed RFC 8259 JSON; on anything else it answers false, and the comparison then fails closed. Names are compared
 * as UTF-16 strings: a `\u` surrogate pair and the raw UTF-8 of the same character decode to the same two chars.
 */
internal object ReferenceDuplicateScan {
    fun hasDuplicate(text: ByteArray): Boolean =
        try {
            Scan(text).run {
                val found = value()
                skipSpace()
                found && at == text.size
            }
        } catch (_: Malformed) {
            false
        }

    private class Malformed : Exception()

    private class Scan(
        private val b: ByteArray,
    ) {
        var at = 0

        /** Reads one value; true when it, or a value inside it, is an object that repeats a member name. */
        fun value(): Boolean {
            skipSpace()
            return when (peek()) {
                '{'.code -> {
                    obj()
                }

                '['.code -> {
                    array()
                }

                '"'.code -> {
                    string()
                    false
                }

                else -> {
                    scalar()
                    false
                }
            }
        }

        private fun obj(): Boolean {
            at++
            val names = HashSet<String>()
            var duplicate = false
            skipSpace()
            if (peek() == '}'.code) return false.also { at++ }
            while (true) {
                skipSpace()
                if (peek() != '"'.code) throw Malformed()
                if (!names.add(string())) duplicate = true
                skipSpace()
                expect(':'.code)
                if (value()) duplicate = true
                skipSpace()
                when (next()) {
                    ','.code -> continue
                    '}'.code -> return duplicate
                    else -> throw Malformed()
                }
            }
        }

        private fun array(): Boolean {
            at++
            var duplicate = false
            skipSpace()
            if (peek() == ']'.code) return false.also { at++ }
            while (true) {
                if (value()) duplicate = true
                skipSpace()
                when (next()) {
                    ','.code -> continue
                    ']'.code -> return duplicate
                    else -> throw Malformed()
                }
            }
        }

        /** A string's decoded value: raw runs as UTF-8, escapes as the chars they name. */
        private fun string(): String {
            expect('"'.code)
            val out = StringBuilder()
            var runStart = at
            while (true) {
                val c = next()
                if (c == '"'.code || c == '\\'.code) {
                    out.append(String(b, runStart, at - 1 - runStart, Charsets.UTF_8))
                    if (c == '"'.code) return out.toString()
                    out.append(escape())
                    runStart = at
                }
            }
        }

        private fun escape(): Char =
            when (val e = next()) {
                '"'.code, '\\'.code, '/'.code -> {
                    e.toChar()
                }

                'b'.code -> {
                    '\b'
                }

                'f'.code -> {
                    '\u000C'
                }

                'n'.code -> {
                    '\n'
                }

                'r'.code -> {
                    '\r'
                }

                't'.code -> {
                    '\t'
                }

                'u'.code -> {
                    if (at + 4 > b.size) throw Malformed()
                    val hex = String(b, at, 4, Charsets.US_ASCII)
                    at += 4
                    hex.toIntOrNull(16)?.toChar() ?: throw Malformed()
                }

                else -> {
                    throw Malformed()
                }
            }

        /** A number, `true`, `false` or `null`: their bytes never hold a name, so only their extent matters. */
        private fun scalar() {
            val start = at
            while (at < b.size && (b[at].toInt().toChar().isLetterOrDigit() || b[at].toInt().toChar() in "+-.")) at++
            if (at == start) throw Malformed()
        }

        fun skipSpace() {
            while (at < b.size && b[at].toInt() in SPACE) at++
        }

        private fun peek(): Int = if (at < b.size) b[at].toInt() else throw Malformed()

        private fun next(): Int = peek().also { at++ }

        private fun expect(c: Int) {
            if (next() != c) throw Malformed()
        }
    }

    private val SPACE = setOf(' '.code, '\t'.code, '\n'.code, '\r'.code)
}
