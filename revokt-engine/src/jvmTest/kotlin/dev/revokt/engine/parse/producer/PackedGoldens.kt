// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.producer

/**
 * A read-only map of golden lines (key → rest of line) that holds each line packed: every run of at least [MIN_RUN]
 * lower-case hex digits as its octets, at half the size, and the text between as it is. Each read decodes the line
 * again, so a caller gets the same string the file holds. The goldens are mostly hex (the oracles' TBS, keys and
 * extension values), and oracle 3a's and 3b's for the large corpus are about 750 MB of text each, held for the whole
 * test run (#490).
 */
internal class PackedGoldens private constructor(
    private val packed: Map<String, ByteArray>,
) : AbstractMap<String, String>() {
    override val size: Int get() = packed.size

    override fun containsKey(key: String): Boolean = packed.containsKey(key)

    override fun get(key: String): String? = packed[key]?.let(::unpack)

    override val keys: Set<String> get() = packed.keys

    override val entries: Set<Map.Entry<String, String>>
        get() =
            object : AbstractSet<Map.Entry<String, String>>() {
                override val size: Int get() = packed.size

                override fun iterator(): Iterator<Map.Entry<String, String>> =
                    packed.entries
                        .asSequence()
                        .map { java.util.AbstractMap.SimpleImmutableEntry(it.key, unpack(it.value)) }
                        .iterator()
            }

    /** Collects lines; a key added twice fails, as the goldens' readers require. */
    class Builder {
        private val packed = LinkedHashMap<String, ByteArray>()

        /** Adds [value] under [key]; returns false, adding nothing, when [key] is already present. */
        fun put(
            key: String,
            value: String,
        ): Boolean = packed.putIfAbsent(key, pack(value)) == null

        fun build(): PackedGoldens = PackedGoldens(packed)
    }

    companion object {
        /** The shortest hex run packed; a shorter one costs about what it saves. */
        const val MIN_RUN = 16

        private const val LATIN1 = 0
        private const val UTF8 = 1
        private const val TEXT = 0
        private const val HEX = 1
        private val DIGITS = "0123456789abcdef".toByteArray(Charsets.ISO_8859_1)

        /** [entries] packed, in their iteration order. */
        fun of(entries: Map<String, String>): PackedGoldens =
            Builder().apply { for ((k, v) in entries) check(put(k, v)) }.build()

        /** [first]'s entries, then [second]'s; the caller has checked that no key is in both. */
        fun concat(
            first: PackedGoldens,
            second: PackedGoldens,
        ): PackedGoldens = PackedGoldens(LinkedHashMap(first.packed).apply { putAll(second.packed) })

        /**
         * [s] packed: a format byte, the length in chars, then segments, each a header `length shl 1 or kind` and its
         * octets: TEXT's chars as ISO-8859-1, HEX's digit pairs as octets. A string with a char above U+00FF is held as
         * UTF-8, unpacked.
         */
        fun pack(s: String): ByteArray {
            if (s.any { it.code > 0xff }) return byteArrayOf(UTF8.toByte()) + s.toByteArray(Charsets.UTF_8)
            val out = Out(s.length + 16)
            out.byte(LATIN1)
            out.varint(s.length)
            var text = 0
            var i = 0
            while (i < s.length) {
                var j = i
                while (j < s.length && isHex(s[j])) j++
                val run = (j - i) and 1.inv()
                if (run >= MIN_RUN) {
                    out.text(s, text, i)
                    out.varint(run / 2 shl 1 or HEX)
                    for (k in i until i + run step 2) out.byte(digit(s[k]) shl 4 or digit(s[k + 1]))
                    text = i + run
                    i = text
                } else {
                    i = maxOf(j, i + 1)
                }
            }
            out.text(s, text, s.length)
            return out.bytes()
        }

        fun unpack(b: ByteArray): String {
            if (b[0].toInt() == UTF8) return String(b, 1, b.size - 1, Charsets.UTF_8)
            var p = 1
            var length = 0
            var shift = 0
            while (true) {
                val v = b[p++].toInt()
                length = length or (v and 0x7f shl shift)
                if (v and 0x80 == 0) break
                shift += 7
            }
            val out = ByteArray(length)
            var o = 0
            while (p < b.size) {
                var header = 0
                shift = 0
                while (true) {
                    val v = b[p++].toInt()
                    header = header or (v and 0x7f shl shift)
                    if (v and 0x80 == 0) break
                    shift += 7
                }
                val n = header ushr 1
                if (header and 1 == HEX) {
                    for (k in p until p + n) {
                        val v = b[k].toInt()
                        out[o++] = DIGITS[v shr 4 and 0xf]
                        out[o++] = DIGITS[v and 0xf]
                    }
                } else {
                    System.arraycopy(b, p, out, o, n)
                    o += n
                }
                p += n
            }
            check(o == length) { "a packed golden decodes to $o chars, not $length" }
            return String(out, Charsets.ISO_8859_1)
        }

        private fun isHex(c: Char) = c in '0'..'9' || c in 'a'..'f'

        private fun digit(c: Char) = if (c <= '9') c - '0' else c - 'a' + 10

        private class Out(
            capacity: Int,
        ) {
            private var buf = ByteArray(capacity)
            private var n = 0

            fun byte(v: Int) {
                if (n == buf.size) buf = buf.copyOf(buf.size * 2)
                buf[n++] = v.toByte()
            }

            fun varint(value: Int) {
                var v = value
                while (v >= 0x80) {
                    byte(v and 0x7f or 0x80)
                    v = v ushr 7
                }
                byte(v)
            }

            /** The chars [from] until [to] of [s] as one TEXT segment, none when empty. */
            fun text(
                s: String,
                from: Int,
                to: Int,
            ) {
                if (from == to) return
                varint(to - from shl 1 or TEXT)
                for (k in from until to) byte(s[k].code)
            }

            fun bytes(): ByteArray = buf.copyOf(n)
        }
    }
}
