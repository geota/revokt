// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import java.math.BigInteger

/**
 * A strict JSON reader for the data artifacts' checks ([VerifyDenylistJarTask]), as the engine's parser reads: UTF-8
 * text of one value and nothing after it, objects with no duplicate key (kept in order), integers exact as
 * [BigInteger], and any other number refused, so a value is never rounded or collapsed before it is compared.
 */
internal object StrictJson {
    class Malformed(message: String) : Exception(message)

    private const val MAX_DEPTH = 64

    /** [bytes] as Map, List, String, BigInteger, Boolean or null; [Malformed] otherwise. */
    fun parse(bytes: ByteArray): Any? {
        val text = Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        val r = Reader(text)
        val value = r.value(0)
        r.space()
        if (r.pos != text.length) throw Malformed("text after the value at ${r.pos}")
        return value
    }

    private class Reader(val s: String) {
        var pos = 0

        fun space() {
            while (pos < s.length && s[pos] in " \t\n\r") pos++
        }

        fun fail(what: String): Nothing = throw Malformed("$what at $pos")

        fun value(depth: Int): Any? {
            if (depth > MAX_DEPTH) fail("too deep")
            space()
            if (pos >= s.length) fail("no value")
            return when (s[pos]) {
                '{' -> obj(depth)
                '[' -> array(depth)
                '"' -> string()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> integer()
            }
        }

        fun literal(word: String, v: Any?): Any? {
            if (!s.startsWith(word, pos)) fail("not a value")
            pos += word.length
            return v
        }

        fun integer(): BigInteger {
            val m = Regex("-?(0|[1-9][0-9]*)").matchAt(s, pos) ?: fail("not a value")
            pos = m.range.last + 1
            if (pos < s.length && s[pos] in ".eE") fail("a number that is not an integer")
            return BigInteger(m.value)
        }

        fun string(): String {
            pos++
            val out = StringBuilder()
            while (true) {
                if (pos >= s.length) fail("an unterminated string")
                val c = s[pos++]
                when {
                    c == '"' -> return out.toString()
                    c < ' ' -> fail("a control character in a string")
                    c != '\\' -> out.append(c)
                    else -> {
                        if (pos >= s.length) fail("an unterminated escape")
                        when (val e = s[pos++]) {
                            '"', '\\', '/' -> out.append(e)
                            'b' -> out.append('\b')
                            'f' -> out.append('\u000C')
                            'n' -> out.append('\n')
                            'r' -> out.append('\r')
                            't' -> out.append('\t')
                            'u' -> {
                                val hex = s.substring(pos, minOf(pos + 4, s.length))
                                if (hex.length != 4 || !hex.all { it in "0123456789abcdefABCDEF" }) fail("a bad \\u escape")
                                out.append(hex.toInt(16).toChar())
                                pos += 4
                            }
                            else -> fail("a bad escape")
                        }
                    }
                }
            }
        }

        fun array(depth: Int): List<Any?> {
            pos++
            val out = ArrayList<Any?>()
            space()
            if (pos < s.length && s[pos] == ']') return out.also { pos++ }
            while (true) {
                out += value(depth + 1)
                space()
                if (pos >= s.length) fail("an unterminated array")
                when (s[pos++]) {
                    ',' -> continue
                    ']' -> return out
                    else -> fail("no comma in an array")
                }
            }
        }

        fun obj(depth: Int): Map<String, Any?> {
            pos++
            val out = LinkedHashMap<String, Any?>()
            space()
            if (pos < s.length && s[pos] == '}') return out.also { pos++ }
            while (true) {
                space()
                if (pos >= s.length || s[pos] != '"') fail("no member name")
                val key = string()
                if (key in out) fail("a duplicate member $key")
                space()
                if (pos >= s.length || s[pos++] != ':') fail("no colon")
                out[key] = value(depth + 1)
                space()
                if (pos >= s.length) fail("an unterminated object")
                when (s[pos++]) {
                    ',' -> continue
                    '}' -> return out
                    else -> fail("no comma in an object")
                }
            }
        }
    }
}
