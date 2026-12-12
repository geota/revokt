// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 cannot read the 2.4 stdlib's metadata and reports the code after a call returning Nothing as unreachable
// (as in revokt-engine's SeedJob); kotlinc's own check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.denylist

import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonBoolean
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.util.Base64
import java.util.zip.GZIPInputStream

/** The job could not produce a verified file: nothing is written ([message] names the clause, never the inputs' text). */
internal class DenylistJobException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

internal fun fail(
    message: String,
    cause: Throwable? = null,
): Nothing = throw DenylistJobException(message, cause)

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

internal fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

internal fun isLowerHex(
    s: String,
    length: Int,
): Boolean = s.length == length && s.all { it in '0'..'9' || it in 'a'..'f' }

/** [bytes] as strict UTF-8 text, or the job fails naming [what]. */
internal fun utf8(
    bytes: ByteArray,
    what: String,
): String =
    try {
        Charsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (e: CharacterCodingException) {
        fail("$what is not UTF-8", e)
    }

/** [content] wrapped as a DER SEQUENCE TLV: the SPKI webpki lists without its tag and length (onecrl.md §3). */
internal fun derSequence(content: ByteArray): ByteArray {
    val n = content.size
    val length =
        if (n < 0x80) {
            byteArrayOf(n.toByte())
        } else {
            val digits =
                generateSequence(n) { it ushr 8 }
                    .takeWhile { it != 0 }
                    .map { it.toByte() }
                    .toList()
                    .reversed()
            byteArrayOf((0x80 or digits.size).toByte()) + digits.toByteArray()
        }
    return byteArrayOf(0x30) + length + content
}

/**
 * A small scanner for the two C-like declarations the job reads: whitespace and line comments are skipped, a block
 * comment fails the job (the lists are never written with one, and skipping it could hide an entry).
 */
internal class Scanner(
    private val text: String,
    var pos: Int,
    private val what: String,
) {
    fun skip() {
        while (pos < text.length) {
            pos =
                when {
                    text[pos].isWhitespace() -> pos + 1
                    text.startsWith("//", pos) -> text.indexOf('\n', pos).takeIf { it >= 0 } ?: text.length
                    text.startsWith("/*", pos) -> fail("$what holds a block comment")
                    else -> return
                }
        }
    }

    /** The next character after [skip], or the job fails at the end of the text. */
    fun peek(): Char {
        skip()
        if (pos >= text.length) fail("$what ends inside the list")
        return text[pos]
    }

    fun expect(token: String) {
        skip()
        if (!text.startsWith(token, pos)) fail("$what: expected '$token' at offset $pos")
        pos += token.length
    }

    /** Consumes [token] when it is next. */
    fun accept(token: String): Boolean {
        skip()
        return text.startsWith(token, pos).also { if (it) pos += token.length }
    }

    /** Consumes the run of characters matching [allowed] (at least one). */
    fun take(allowed: (Char) -> Boolean): String {
        val start = pos
        while (pos < text.length && allowed(text[pos])) pos++
        if (pos == start) fail("$what: an empty token at offset $start")
        return text.substring(start, pos)
    }

    companion object {
        /**
         * A scanner just after the one declaration [declaration] matches in [text]. It must match once in the raw text
         * and once in its [activeCode], so a copy inside a comment or a literal is ambiguous and fails the job, as do
         * none, two, one inside braces (a `mod`, a function, a namespace) and one under an attribute.
         */
        fun after(
            text: String,
            declaration: Regex,
            what: String,
        ): Scanner {
            val code = activeCode(text)
            val raw = declaration.findAll(text).count()
            val active = declaration.findAll(code).toList()
            val single = raw == 1 && active.size == 1
            if (!single) fail("$what: ${active.size} active and $raw written declarations of the list, not one")
            val at = active.single().range
            val before = code.substring(0, at.first)
            val nested = before.count { it == '{' } != before.count { it == '}' }
            if (nested) fail("$what: the declaration is not at the top level")
            val attributed = before.trimEnd().endsWith(']')
            if (attributed) fail("$what: the declaration is under an attribute")
            val conditional = Regex("""(?m)^\s*#\s*(if|ifdef|ifndef|elif|else)\b|#!\s*\[""").containsMatchIn(code)
            if (conditional) fail("$what: the source compiles conditionally")
            return Scanner(text, at.last + 1, what)
        }

        /**
         * [text] with every comment and the inside of every string and character literal blanked to spaces (line breaks
         * kept), so offsets are unchanged: what a compiler reads as code. Block comments nest, as Rust's do; reading a
         * C comment as nested can only hide code, which fails the job, never show a comment as code.
         */
        fun activeCode(text: String): String {
            val out = StringBuilder(text)

            fun blank(
                from: Int,
                to: Int,
            ) {
                for (k in from until minOf(to, text.length)) if (out[k] != '\n') out[k] = ' '
            }
            var i = 0
            while (i < text.length) {
                val end =
                    when {
                        text.startsWith("//", i) -> {
                            text.indexOf('\n', i).takeIf { it >= 0 } ?: text.length
                        }

                        text.startsWith("/*", i) -> {
                            blockEnd(text, i)
                        }

                        text[i] == '"' -> {
                            stringEnd(text, i)
                        }

                        text[i] == '\'' -> {
                            CHAR
                                .matchAt(text, i)
                                ?.range
                                ?.last
                                ?.plus(1)
                        }

                        else -> {
                            null
                        }
                    }
                if (end == null) {
                    i++
                } else {
                    // A literal keeps its quotes; a comment is blanked whole.
                    if (text[i] == '"' || text[i] == '\'') blank(i + 1, end - 1) else blank(i, end)
                    i = end
                }
            }
            return out.toString()
        }

        private val CHAR = Regex("""'(\\[^']{1,10}|[^'\\\n])'""")

        private fun blockEnd(
            text: String,
            start: Int,
        ): Int {
            var depth = 0
            var j = start
            while (j < text.length) {
                when {
                    text.startsWith("/*", j) -> depth++.also { j += 2 }
                    text.startsWith("*/", j) -> if (--depth == 0) return j + 2 else j += 2
                    else -> j++
                }
            }
            return text.length
        }

        private fun stringEnd(
            text: String,
            start: Int,
        ): Int {
            var j = start + 1
            while (j < text.length && text[j] != '"') j += if (text[j] == '\\') 2 else 1
            return minOf(j + 1, text.length)
        }
    }
}

/**
 * Chromium's `kSPKIBlockList` (onecrl.md §3), read from `chromium/src` through Gitiles: `main`'s commit, then the
 * `.inc` and the `LICENSE` at that commit, so both name one tree.
 */
internal object Chromium {
    const val BASE = "https://chromium.googlesource.com/chromium/src/+/"
    const val MAIN_URL = BASE + "refs/heads/main?format=JSON"
    const val INC = "net/cert/cert_verify_proc_blocklist.inc"
    const val LICENSE = "LICENSE"
    private const val XSSI = ")]}'"
    private const val COMMIT_HEX = 40
    private const val ENTRY_BYTES = 32

    /** The declaration Chromium compiles: 32-byte rows, as `crypto::hash::kSha256Size` or the literal 32. */
    private val DECLARATION =
        Regex(
            """\bstatic\s+constexpr\s+uint8_t\s+kSPKIBlockList\s*\[\s*]\s*\[\s*(crypto::hash::kSha256Size|32)\s*]\s*=\s*\{""",
        )

    /** A file at [commit], as Gitiles' `?format=TEXT` serves it (base64). */
    fun fileUrl(
        commit: String,
        path: String,
    ): String = "$BASE$commit/$path?format=TEXT"

    /** The commit Gitiles names for `main`: `)]}'`, then an object whose `commit` is 40 lowercase hex. */
    fun commit(body: ByteArray): String {
        val text = utf8(body, "Gitiles' main")
        if (!text.startsWith(XSSI)) fail("Gitiles' main does not start with its $XSSI prefix")
        val json =
            try {
                Json.parse(text.substring(XSSI.length).encodeToByteArray())
            } catch (e: JsonParseException) {
                fail("Gitiles' main is not JSON", e)
            }
        val commit = ((json as? JsonObject)?.get("commit") as? JsonString)?.value
        if (commit == null || !isLowerHex(commit, COMMIT_HEX)) fail("Gitiles' main names no 40-hex commit")
        return commit
    }

    /** A `?format=TEXT` body: the file in strict base64. */
    fun decodeText(
        body: ByteArray,
        what: String,
    ): ByteArray =
        try {
            Base64.getDecoder().decode(body)
        } catch (e: IllegalArgumentException) {
            fail("$what is not base64", e)
        }

    /** Every row of `kSPKIBlockList`, each 32 bytes as it is (onecrl.md §3), in file order; never `kKnownInterceptionList`. */
    fun blockList(inc: ByteArray): List<ByteArray> {
        val what = "Chromium's kSPKIBlockList"
        val s = Scanner.after(utf8(inc, INC), DECLARATION, what)
        val rows = ArrayList<ByteArray>()
        while (!s.accept("}")) {
            s.expect("{")
            val row = ByteArrayOutputStream()
            while (!s.accept("}")) {
                s.expect("0x")
                val digits = s.take { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
                if (digits.length != 2) fail("$what: a byte that is not two hex digits")
                row.write(digits.toInt(16))
                if (s.peek() != '}') s.expect(",")
            }
            if (row.size() != ENTRY_BYTES) fail("$what: row ${rows.size} has ${row.size()} bytes, not $ENTRY_BYTES")
            rows += row.toByteArray()
            if (s.peek() != '}') s.expect(",")
        }
        s.expect(";")
        if (rows.isEmpty()) fail("$what is empty")
        return rows
    }
}

/**
 * rustls-webpki's `DISTRUSTED_SPKIS` (onecrl.md §3), read from its newest release on crates.io: the sparse index names
 * the version and the `.crate`'s checksum, and the `.crate` is that version's source.
 */
internal object Webpki {
    const val NAME = "rustls-webpki"
    const val INDEX_URL = "https://index.crates.io/ru/st/rustls-webpki"
    private const val CKSUM_HEX = 64

    private val DECLARATION =
        Regex(
            """\b(pub(\s*\(\s*crate\s*\))?\s+)?const\s+DISTRUSTED_SPKIS\s*:\s*&\s*\[\s*&\s*\[\s*u8\s*]\s*]\s*=\s*&\s*\[""",
        )
    private val SEMVER =
        Regex("""(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?""")
    private val PATH = Regex("""[A-Za-z0-9_-][A-Za-z0-9_.-]*(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*""")

    /** A release: its version and the SHA-256 of its `.crate` that the index records, lowercase hex. */
    data class Release(
        val version: String,
        val cksum: String,
    )

    fun crateUrl(version: String): String = "https://static.crates.io/crates/$NAME/$NAME-$version.crate"

    /**
     * The newest release in the sparse index [body]: the highest version that is neither yanked nor a pre-release
     * (what Cargo resolves by default, B173). Every line must be one of this crate's versions with a 64-hex `cksum`.
     */
    fun newest(body: ByteArray): Release {
        val releases = utf8(body, "the index").split('\n').filter { it.isNotEmpty() }.mapNotNull(::release)
        val order = compareBy<Pair<List<Long>, Release>>({ it.first[0] }, { it.first[1] }, { it.first[2] })
        val newest = releases.maxWithOrNull(order) ?: fail("the index lists no release of $NAME")
        val tied = releases.count { order.compare(it, newest) == 0 }
        if (tied != 1) fail("two releases of $NAME share ${newest.second.version}")
        if ('+' in newest.second.version) fail("$NAME ${newest.second.version} carries build metadata")
        return newest.second
    }

    /** One index [line] as its version's numbers and the release, or null when it is yanked or a pre-release. */
    private fun release(line: String): Pair<List<Long>, Release>? {
        val entry =
            try {
                Json.parse(line.encodeToByteArray()) as? JsonObject
            } catch (e: JsonParseException) {
                fail("an index line is not JSON", e)
            } ?: fail("an index line is not an object")
        val vers = (entry["vers"] as? JsonString)?.value
        val match = vers?.let { SEMVER.matchEntire(it) }
        val cksum = (entry["cksum"] as? JsonString)?.value
        val yanked = (entry["yanked"] as? JsonBoolean)?.value
        if ((entry["name"] as? JsonString)?.value != NAME) fail("an index line is not a $NAME version")
        if (match == null || cksum == null || yanked == null) {
            fail("an index line is not a $NAME version with vers, cksum and yanked")
        }
        if (!isLowerHex(cksum, CKSUM_HEX)) fail("$NAME $vers's cksum is not 64 lowercase hex")
        if (yanked || match.groupValues[4].isNotEmpty()) return null
        return match.groupValues.subList(1, 4).map { it.toLong() } to Release(vers, cksum)
    }

    /**
     * Each `include_bytes!` file of `DISTRUSTED_SPKIS` in `src/verify_cert.rs` of [files] (the `.crate` of [version]),
     * in list order: the SPKI contents without tag and length.
     */
    fun distrusted(
        files: Map<String, ByteArray>,
        version: String,
    ): List<ByteArray> {
        val src = "$NAME-$version/src/"
        val what = "$NAME's DISTRUSTED_SPKIS"
        val source = files[src + "verify_cert.rs"] ?: fail("the .crate holds no src/verify_cert.rs")
        val s = Scanner.after(utf8(source, "src/verify_cert.rs"), DECLARATION, what)
        val out = ArrayList<ByteArray>()
        while (!s.accept("]")) {
            s.expect("include_bytes!")
            s.expect("(")
            s.expect("\"")
            val path = s.take { it != '"' && it != '\n' }
            s.expect("\"")
            s.expect(")")
            val plain = PATH.matches(path) && path.split('/').none { it == "." || it == ".." }
            if (!plain) fail("$what: entry ${out.size} names no plain relative path")
            val bytes = files[src + path] ?: fail("$what: entry ${out.size}'s file is not in the .crate")
            if (bytes.isEmpty()) fail("$what: entry ${out.size}'s file is empty")
            out += bytes
            if (s.peek() != ']') s.expect(",")
        }
        s.expect(";")
        if (out.isEmpty()) fail("$what is empty")
        return out
    }
}

/** A `.crate`: a gzipped tar of one version's sources. Only regular files are kept; nothing is written to disk. */
internal object CrateArchive {
    const val MAX_UNPACKED: Int = 64 shl 20
    private const val BLOCK = 512
    private const val MAX_ENTRIES = 100_000

    /** Every regular file of [crate] by its path in the archive. A header that does not check out fails the job. */
    @Suppress("CyclomaticComplexMethod") // One loop over the tar's entry kinds.
    fun files(crate: ByteArray): Map<String, ByteArray> {
        val tar = gunzip(crate)
        val out = LinkedHashMap<String, ByteArray>()
        var pos = 0
        var longName: String? = null
        var entries = 0
        while (true) {
            if (pos + BLOCK > tar.size) fail("the .crate's tar ends without its end blocks")
            if ((pos until pos + BLOCK).all { tar[it] == 0.toByte() }) return out
            if (++entries > MAX_ENTRIES) fail("the .crate holds more than $MAX_ENTRIES entries")
            val header = tar.copyOfRange(pos, pos + BLOCK)
            val posix = checkHeader(header)
            val size = octal(header, 124, 12)
            val dataStart = pos + BLOCK
            if (size > tar.size - dataStart) fail("a .crate entry runs past the archive")
            val data = tar.copyOfRange(dataStart, dataStart + size.toInt())
            pos = dataStart + ((size + BLOCK - 1) / BLOCK * BLOCK).toInt()
            // A POSIX ustar path is its prefix field, a slash and its name field; GNU's header has no prefix field.
            val prefix = if (posix) cString(header, 345, 155) else ""
            val name = longName ?: cString(header, 0, 100).let { if (prefix.isEmpty()) it else "$prefix/$it" }
            longName = null
            when (header[156].toInt().toChar()) {
                '0', '\u0000' -> if (out.put(name, data) != null) fail("the .crate holds two entries named alike")
                'L' -> longName = cString(data, 0, data.size)
                'x', 'g' -> fail("the .crate holds a pax header, which Cargo does not write")
                else -> Unit // Directories and links: not files the job reads.
            }
        }
    }

    private fun gunzip(crate: ByteArray): ByteArray {
        val tar =
            try {
                GZIPInputStream(ByteArrayInputStream(crate)).use { it.readNBytes(MAX_UNPACKED + 1) }
            } catch (e: IOException) {
                fail("the .crate is not gzip", e)
            }
        if (tar.size > MAX_UNPACKED) fail("the .crate unpacks to more than $MAX_UNPACKED bytes")
        return tar
    }

    /**
     * POSIX `ustar\u000000` (true) or GNU `ustar  \u0000` (false), and the header checksum with its own field as
     * spaces; anything else fails the job.
     */
    private fun checkHeader(header: ByteArray): Boolean {
        val magic = String(header, 257, 8, Charsets.ISO_8859_1)
        if (magic != "ustar\u000000" && magic != "ustar  \u0000") fail("a .crate entry is not a ustar header")
        var sum = 0L
        for (i in header.indices) sum += if (i in 148 until 156) ' '.code else header[i].toInt() and 0xff
        if (sum != octal(header, 148, 8)) fail("a .crate entry's header checksum does not match")
        return magic == "ustar\u000000"
    }

    private fun octal(
        b: ByteArray,
        offset: Int,
        length: Int,
    ): Long {
        val text = String(b, offset, length, Charsets.ISO_8859_1).trim(' ', '\u0000')
        val octal = text.isNotEmpty() && text.length <= 11 && text.all { it in '0'..'7' }
        if (!octal) fail("a .crate header field is not octal")
        return text.toLong(8)
    }

    private fun cString(
        b: ByteArray,
        offset: Int,
        length: Int,
    ): String {
        val end = (offset until offset + length).firstOrNull { b[it] == 0.toByte() } ?: (offset + length)
        return utf8(b.copyOfRange(offset, end), "a .crate entry's name")
    }
}
