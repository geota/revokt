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
 * A small scanner over one list's body, already checked line by line ([Chromium.blockList]): whitespace and line
 * comments are skipped.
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
}

/**
 * The strict reading of a source file (B173): the job accepts a list only in today's canonical shape, whole line by
 * whole line, and fails on anything its grammar does not model, so an upstream reshaping fails the run loudly and the
 * maintainer updates the grammar. Text with a byte-order mark, a carriage return or a line ending in a backslash (a
 * C++ line splice) is refused before any line is read.
 */
internal object Source {
    private const val BOM = "\uFEFF"

    fun lines(
        text: String,
        what: String,
    ): List<String> {
        if (text.startsWith(BOM)) fail("$what starts with a byte-order mark")
        if ('\r' in text) fail("$what holds a carriage return")
        val lines = text.split('\n')
        if (lines.any { it.endsWith('\\') }) fail("$what has a line ending in a backslash")
        return lines
    }

    /**
     * [text] with every comment and the inside of every string and character literal blanked to spaces (line breaks
     * kept), so offsets are unchanged: what a compiler reads as code, for text that holds no raw string (refused before
     * this runs). Block comments nest, as Rust's do.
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

    /** The lists the file declares today; another name is a reshaping the grammar does not model. */
    private val LISTS = setOf("kSPKIBlockList", "kKnownInterceptionList")
    private const val HEAD = "static constexpr uint8_t"
    private val NAMED = Regex("""(k[A-Za-z]+)\[]\[crypto::hash::kSha256Size] = \{""")
    private val COMMENT = Regex("""[ ]*//.*""")
    private val BODY = Regex("""[ ]*\{?0x[0-9a-f]{2}(, 0x[0-9a-f]{2})*,?}?,?""")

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

    /**
     * Every row of `kSPKIBlockList`, each 32 bytes as it is (onecrl.md §3), in file order; never
     * `kKnownInterceptionList`. The whole file must be today's shape (B173): blank lines, line comments, and the two
     * lists, each `static constexpr uint8_t` then `<name>[][crypto::hash::kSha256Size] = {` (on one line or two), rows
     * of lowercase `0x` bytes and commas, and `};` alone on its line. A preprocessor line, a raw string, a macro or any
     * other construct is no line of the grammar and fails the job.
     */
    fun blockList(inc: ByteArray): List<ByteArray> {
        val what = "Chromium's kSPKIBlockList"
        val lines = Source.lines(utf8(inc, INC), INC)
        var found: List<ByteArray>? = null
        var i = 0
        while (i < lines.size) {
            val line = lines[i]
            if (line.isEmpty() || COMMENT.matches(line)) {
                i++
                continue
            }
            val (name, body) = declaration(lines, i)
            if (name == null || name !in LISTS) fail("$INC: line ${i + 1} is not a line of the list grammar")
            val end =
                (body until lines.size).firstOrNull { lines[it] == "};" } ?: fail("$INC: $name has no closing line")
            val stray = (body until end).firstOrNull { !COMMENT.matches(lines[it]) && !BODY.matches(lines[it]) }
            if (stray != null) fail("$INC: line ${stray + 1} is not a line of the list grammar")
            val rows = rows(lines.subList(body, end).joinToString("\n") + "\n}", "Chromium's $name")
            if (name == "kSPKIBlockList") {
                if (found != null) fail("$what is declared twice")
                found = rows
            }
            i = end + 1
        }
        return found ?: fail("$what is not declared")
    }

    /** The list declared at line [i] of [lines] (null when none is) and the index of its first body line. */
    private fun declaration(
        lines: List<String>,
        i: Int,
    ): Pair<String?, Int> {
        val line = lines[i]
        return when {
            line.startsWith("$HEAD ") -> {
                NAMED.matchEntire(line.removePrefix("$HEAD "))?.groupValues?.get(1) to i + 1
            }

            line == HEAD -> {
                lines
                    .getOrNull(i + 1)
                    ?.let { NAMED.matchEntire(it.trimStart(' ')) }
                    ?.groupValues
                    ?.get(1) to
                    i + 2
            }

            else -> {
                null to i
            }
        }
    }

    /** The rows of one list's [body] (its lines, then a closing brace), each 32 bytes; the list must not be empty. */
    private fun rows(
        body: String,
        what: String,
    ): List<ByteArray> {
        val s = Scanner(body, 0, what)
        val rows = ArrayList<ByteArray>()
        while (!s.accept("}")) {
            s.expect("{")
            val row = ByteArrayOutputStream()
            while (!s.accept("}")) {
                s.expect("0x")
                val digits = s.take { it in '0'..'9' || it in 'a'..'f' }
                if (digits.length != 2) fail("$what: a byte that is not two hex digits")
                row.write(digits.toInt(16))
                if (s.peek() != '}') s.expect(",")
            }
            if (row.size() != ENTRY_BYTES) fail("$what: row ${rows.size} has ${row.size()} bytes, not $ENTRY_BYTES")
            rows += row.toByteArray()
            if (s.peek() != '}') s.expect(",")
        }
        s.skip()
        if (s.pos != body.length) fail("$what: text after the list")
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

    /** The declaration line, its entry lines and its closing line, exactly as rustls-webpki writes them today. */
    private const val HEADER = "pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &["
    private val ENTRY = Regex("""    include_bytes!\("([A-Za-z0-9_./-]+)"\),""")
    private val COMMENT = Regex("""[ ]*//.*""")
    private val DECLARED = Regex("""\b(const|static)\s+DISTRUSTED_SPKIS\b""")

    /**
     * Constructs the reader does not model, refused anywhere in the file: a raw string (inside which anything can look
     * like code), a macro definition or a macro that turns tokens into a value, an `include!`, a conditional attribute
     * and an inner attribute (which could disable the whole module).
     */
    private val UNMODELLED =
        listOf(
            Regex("""(^|[^A-Za-z0-9_])b?r#*"""") to "a raw string",
            Regex("""\bmacro_rules!""") to "macro_rules!",
            Regex("""\bstringify!""") to "stringify!",
            Regex("""\binclude!""") to "include!",
            Regex("""\bcfg_attr\b""") to "cfg_attr",
            Regex("""#!\s*\[""") to "an inner attribute",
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
     * in list order: the SPKI contents without tag and length. Read in today's shape only (B173): the file holds none of
     * [UNMODELLED]; the declaration is the one line [HEADER], at the top level, outside every comment and literal, after
     * a finished item (so under no attribute such as `#[cfg]`), and the file's only declaration of the name; then
     * `include_bytes!` lines of plain relative paths, or line comments, then `];` alone on its line.
     */
    fun distrusted(
        files: Map<String, ByteArray>,
        version: String,
    ): List<ByteArray> {
        val src = "$NAME-$version/src/"
        val what = "$NAME's DISTRUSTED_SPKIS"
        val source = files[src + "verify_cert.rs"] ?: fail("the .crate holds no src/verify_cert.rs")
        val text = utf8(source, "src/verify_cert.rs")
        val lines = Source.lines(text, "src/verify_cert.rs")
        val unmodelled = UNMODELLED.firstOrNull { it.first.containsMatchIn(text) }
        if (unmodelled != null) fail("src/verify_cert.rs holds ${unmodelled.second}, which the reader does not model")
        val start = declarationLine(lines, Source.activeCode(text).split('\n'), what)
        val end = (start + 1 until lines.size).firstOrNull { lines[it] == "];" } ?: fail("$what has no closing line")
        val out = ArrayList<ByteArray>()
        for (k in start + 1 until end) {
            if (COMMENT.matches(lines[k])) continue
            val path =
                ENTRY.matchEntire(lines[k])?.groupValues?.get(1)
                    ?: fail("$what: line ${k + 1} is not a line of the list grammar")
            val plain = PATH.matches(path) && path.split('/').none { it == "." || it == ".." }
            if (!plain) fail("$what: entry ${out.size} names no plain relative path")
            val bytes = files[src + path] ?: fail("$what: entry ${out.size}'s file is not in the .crate")
            if (bytes.isEmpty()) fail("$what: entry ${out.size}'s file is empty")
            out += bytes
        }
        if (out.isEmpty()) fail("$what is empty")
        return out
    }

    /**
     * The index of the one [HEADER] line in [lines], when [code] (the same lines as a compiler reads them) shows it as
     * the file's only declaration of the name, whole, at the top level and after a finished item.
     */
    private fun declarationLine(
        lines: List<String>,
        code: List<String>,
        what: String,
    ): Int {
        val at = lines.indices.filter { lines[it] == HEADER }
        val declared = code.sumOf { DECLARED.findAll(it).count() }
        val single = at.size == 1 && declared == 1
        if (!single) fail("$what: ${at.size} declaration lines and $declared declarations, not one")
        val start = at.single()
        if (code[start] != lines[start]) fail("$what: the declaration line is inside a comment or a literal")
        val before = code.subList(0, start)
        val nested = before.sumOf { l -> l.count { it == '{' } } != before.sumOf { l -> l.count { it == '}' } }
        if (nested) fail("$what: the declaration is not at the top level")
        val previous = before.lastOrNull { it.isNotBlank() }?.trim()
        val afterItem = previous == null || previous.endsWith("}") || previous.endsWith(";")
        if (!afterItem) fail("$what: the declaration follows no finished item (an attribute?)")
        return start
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
            val type = header[156].toInt().toChar()
            if ((type == '0' || type == '\u0000') && !canonical(name)) fail("a .crate member's path is not canonical")
            longName = null
            when (type) {
                '0', '\u0000' -> if (out.put(name, data) != null) fail("the .crate holds two entries named alike")
                'L' -> longName = cString(data, 0, data.size)
                'x', 'g' -> fail("the .crate holds a pax header, which Cargo does not write")
                else -> Unit // Directories and links: not files the job reads.
            }
        }
    }

    /**
     * A path Cargo's unpacker would write to exactly this name: not empty, relative, `/`-separated with no empty, `.`
     * or `..` segment and no backslash, so two members never name one file.
     */
    private fun canonical(path: String): Boolean =
        path.isNotEmpty() && '\\' !in path && path.split('/').none { it.isEmpty() || it == "." || it == ".." }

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
