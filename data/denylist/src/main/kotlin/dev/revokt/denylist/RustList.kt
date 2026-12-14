// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 cannot read the 2.4 stdlib's metadata and reports the code after a call returning Nothing as unreachable
// (as in revokt-engine's SeedJob); kotlinc's own check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.denylist

/** One Rust token: an identifier, one punctuation character, a literal or a lifetime, with its 0-based line. */
internal class RustToken(
    val kind: Kind,
    val text: String,
    val line: Int,
) {
    enum class Kind { IDENT, PUNCT, LITERAL, LIFETIME }

    fun isPunct(c: String): Boolean = kind == Kind.PUNCT && text == c

    fun isIdent(name: String): Boolean = kind == Kind.IDENT && text == name

    override fun toString(): String = text
}

/**
 * A small, real Rust lexer (B173): what rustc sees once comments are gone. Line comments, nested block comments,
 * normal, byte and C strings with their escapes, raw strings of any `#` count, character and byte literals, lifetimes,
 * raw identifiers and numbers are each read whole; anything else is one punctuation character. A non-ASCII character
 * outside a comment or literal, or an unterminated comment or literal, fails the job: the reader models only ASCII code.
 */
internal object RustLexer {
    private val STRING_PREFIXES = setOf("b", "c")
    private val RAW_PREFIXES = setOf("r", "br", "cr")

    @Suppress("CyclomaticComplexMethod", "NestedBlockDepth", "LongMethod") // One dispatch over Rust's token kinds.
    fun tokens(
        text: String,
        what: String,
    ): List<RustToken> {
        val out = ArrayList<RustToken>()
        var i = 0
        var line = 0

        fun advanceTo(end: Int) {
            for (k in i until end) if (text[k] == '\n') line++
            i = end
        }
        while (i < text.length) {
            val c = text[i]
            val start = i
            val startLine = line
            when {
                c == '\n' || c == ' ' || c == '\t' -> {
                    advanceTo(i + 1)
                }

                text.startsWith("//", i) -> {
                    advanceTo(text.indexOf('\n', i).takeIf { it >= 0 } ?: text.length)
                }

                text.startsWith("/*", i) -> {
                    advanceTo(blockEnd(text, i, what))
                }

                c == '"' -> {
                    advanceTo(stringEnd(text, i, what))
                    out += RustToken(RustToken.Kind.LITERAL, text.substring(start, i), startLine)
                }

                c == '\'' -> {
                    val end = charEnd(text, i)
                    if (end != null) {
                        advanceTo(end)
                        out += RustToken(RustToken.Kind.LITERAL, text.substring(start, i), startLine)
                    } else {
                        val name = identEnd(text, i + 1)
                        if (name == i + 1) fail("$what: a stray quote on line ${line + 1}")
                        advanceTo(name)
                        out += RustToken(RustToken.Kind.LIFETIME, text.substring(start, i), startLine)
                    }
                }

                c == '_' || c in 'a'..'z' || c in 'A'..'Z' -> {
                    val end = identEnd(text, i)
                    val word = text.substring(i, end)
                    val next = text.getOrNull(end)
                    when {
                        word in RAW_PREFIXES && (next == '"' || (next == '#' && rawStart(text, end))) -> {
                            advanceTo(rawEnd(text, end, what))
                            out += RustToken(RustToken.Kind.LITERAL, text.substring(start, i), startLine)
                        }

                        word in STRING_PREFIXES && next == '"' -> {
                            advanceTo(stringEnd(text, end, what))
                            out += RustToken(RustToken.Kind.LITERAL, text.substring(start, i), startLine)
                        }

                        word == "b" && next == '\'' -> {
                            advanceTo(charEnd(text, end) ?: fail("$what: a bad byte literal on line ${line + 1}"))
                            out += RustToken(RustToken.Kind.LITERAL, text.substring(start, i), startLine)
                        }

                        word == "r" && next == '#' -> {
                            // A raw identifier, r#name.
                            val nameEnd = identEnd(text, end + 1)
                            if (nameEnd == end + 1) fail("$what: a bad raw identifier on line ${line + 1}")
                            advanceTo(nameEnd)
                            out += RustToken(RustToken.Kind.IDENT, text.substring(end + 1, i), startLine)
                        }

                        else -> {
                            advanceTo(end)
                            out += RustToken(RustToken.Kind.IDENT, word, startLine)
                        }
                    }
                }

                c in '0'..'9' -> {
                    advanceTo(
                        NUMBER
                            .matchAt(text, i)
                            ?.range
                            ?.last
                            ?.plus(1) ?: fail("$what: a bad number on line ${line + 1}"),
                    )
                    out += RustToken(RustToken.Kind.LITERAL, text.substring(start, i), startLine)
                }

                c.code in 0x21..0x7e -> {
                    advanceTo(i + 1)
                    out += RustToken(RustToken.Kind.PUNCT, c.toString(), startLine)
                }

                else -> {
                    fail("$what: a character the reader does not model on line ${line + 1}")
                }
            }
        }
        return out
    }

    private val NUMBER = Regex("""[0-9][0-9A-Za-z_]*(\.[0-9][0-9_]*([eE][+-]?[0-9_]+)?[A-Za-z0-9_]*)?""")

    private fun isIdentChar(c: Char): Boolean = c == '_' || c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9'

    private fun identEnd(
        text: String,
        from: Int,
    ): Int {
        var j = from
        while (j < text.length && isIdentChar(text[j])) j++
        if (j == from) return from
        // An identifier cannot start with a digit.
        return if (text[from] in '0'..'9') from else j
    }

    private fun blockEnd(
        text: String,
        start: Int,
        what: String,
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
        fail("$what: an unterminated block comment")
    }

    /** The end of a normal string whose opening quote is at [quote], escapes (a line break too) skipped. */
    private fun stringEnd(
        text: String,
        quote: Int,
        what: String,
    ): Int {
        var j = quote + 1
        while (j < text.length) {
            when (text[j]) {
                '\\' -> j += 2
                '"' -> return j + 1
                else -> j++
            }
        }
        fail("$what: an unterminated string")
    }

    private fun rawStart(
        text: String,
        from: Int,
    ): Boolean {
        var j = from
        while (j < text.length && text[j] == '#') j++
        return j < text.length && text[j] == '"'
    }

    /** The end of a raw string whose `#`s or quote start at [from]: the quote followed by as many `#`s. */
    private fun rawEnd(
        text: String,
        from: Int,
        what: String,
    ): Int {
        var j = from
        while (text[j] == '#') j++
        val close = "\"" + "#".repeat(j - from)
        val end = text.indexOf(close, j + 1)
        if (end < 0) fail("$what: an unterminated raw string")
        return end + close.length
    }

    /** The end of a character literal at [quote], or null when the quote starts a lifetime or a label. */
    private fun charEnd(
        text: String,
        quote: Int,
    ): Int? {
        val first = text.getOrNull(quote + 1) ?: return null
        if (first == '\\') {
            // The escaped character (a quote too) is skipped: '\'' closes at its third quote.
            val close = text.indexOf('\'', quote + 3)
            return if (close in quote + 3..quote + 12 && '\n' !in text.substring(quote, close)) close + 1 else null
        }
        val width = if (first.isHighSurrogate()) 2 else 1
        return if (first != '\'' && first != '\n' &&
            text.getOrNull(quote + 1 + width) == '\''
        ) {
            quote + 2 + width
        } else {
            null
        }
    }
}

/**
 * rustls-webpki's `DISTRUSTED_SPKIS` read from its tokens ([RustLexer], B173), so what the reader takes for the list is
 * what rustc compiles:
 * - no inner attribute (`#!`), and every outer attribute one of [KNOWN_ATTRIBUTES], token for token;
 * - no `macro_rules!` anywhere, and no macro invocation in item position at the top level, where one could expand to
 *   items;
 * - `include_bytes` only as the list's macro, so no import or definition can shadow it;
 * - the name used only as that constant: no second declaration, import or binding ([names]);
 * - one declaration of the name, the list's: `pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &[`, at delimiter depth 0
 *   (no macro or item encloses it) right after a finished item (no attribute on it), then `include_bytes!("<path>"),`
 *   entries of plain string literals and `];`.
 */
internal object RustList {
    /**
     * The outer attributes `src/verify_cert.rs` holds today, each as its full token sequence: any other attribute, a
     * `cfg` or a path-qualified or unknown name that could be a procedural macro, fails the job.
     */
    private val KNOWN_ATTRIBUTES: Set<String> =
        setOf(
            """cfg ( feature = "alloc" )""",
            """cfg ( all ( test , feature = "alloc" , any ( feature = "ring" , feature = "aws-lc-rs" ) ) )""",
            "allow ( clippy : : large_enum_variant )",
            "derive ( Clone , Copy )",
            "derive ( Clone , Copy , Debug , Eq , PartialEq )",
            "derive ( Clone , Copy , PartialEq )",
            "derive ( Clone , PartialEq , Eq )",
            "inline",
            "test",
        )

    private val HEAD = "pub ( crate ) const DISTRUSTED_SPKIS : & [ & [ u8 ] ] = & [".split(' ')

    /** The tokens that, before a name, bind it: a declaration, an import, a pattern. */
    private val DECLARING =
        setOf(
            "const",
            "static",
            "fn",
            "as",
            "struct",
            "enum",
            "type",
            "mod",
            "union",
            "trait",
            "use",
            "let",
            "mut",
            "ref",
        )

    /** The tokens that may follow the name where an expression uses it. */
    private val EXPRESSION_ENDS = setOf(",", ")", ";", "]", "}", ".")

    /** The tokens after which an item starts: the end of an item, or of the attribute on it. */
    private val ITEM_ENDS = setOf(";", "}", "]")
    private val PLAIN_STRING = Regex(""""[A-Za-z0-9_./-]+"""")

    /** The declaration's line and the entries' paths. */
    class Found(
        val line: Int,
        val paths: List<String>,
    )

    fun read(
        tokens: List<RustToken>,
        what: String,
    ): Found {
        val depth = depths(tokens, what)
        attributes(tokens, what)
        val starts = tokens.indices.filter { at -> HEAD.indices.all { tokens.getOrNull(at + it)?.text == HEAD[it] } }
        if (starts.size != 1) fail("$what: ${starts.size} list declarations, not one")
        val start = starts.single()
        names(tokens, start + HEAD.indexOf("DISTRUSTED_SPKIS"), what)
        if (depth[start] != 0) fail("$what: the declaration is not at the top level")
        val afterItem = tokens.getOrNull(start - 1)?.let { it.isPunct(";") || it.isPunct("}") } ?: true
        if (!afterItem) fail("$what: the declaration follows no finished item (an attribute?)")
        val (paths, entryAt) = entries(tokens, start + HEAD.size, what)
        macros(tokens, depth, entryAt, what)
        return Found(tokens[start].line, paths)
    }

    /**
     * Another source file of the crate ([tokens]) defines or imports no `include_bytes` that could shadow the builtin
     * the list calls: the name appears only as a macro call, never after `macro_rules!`, in an import or a binding.
     */
    fun checkNoShadow(
        tokens: List<RustToken>,
        what: String,
    ) {
        for (i in tokens.indices.filter { tokens[it].isIdent("include_bytes") }) {
            val call = tokens.getOrNull(i + 1)?.isPunct("!") == true && tokens.getOrNull(i - 1)?.isPunct("!") != true
            if (!call) fail("$what: include_bytes is defined or imported on line ${tokens[i].line + 1}")
        }
    }

    /**
     * The crate-wide rules (B173), on every source file of the crate ([tokens] of [what]): a lexical allowlist of what
     * today's crate holds, failing on anything new, so nothing can bring in an `include_bytes` other than the builtin.
     * - `macro_rules!` only under a name other than `include_bytes` ([checkNoShadow] refuses that name anywhere);
     * - `#[macro_use]` only on an in-crate `mod x;`, or the exact `#[cfg_attr(test, macro_use)]` on `extern crate alloc`;
     * - `extern crate` only `std` and `alloc`, under today's exact attributes ([EXTERN_CRATES]);
     * - `#[path]` only as `#[path = "."]` or `#[path = "alg_tests.rs"]`;
     * - a glob import only from `super`, `self` or `crate`, or of an enum the crate declares ([enums], whose variants
     *   are no macros);
     * - an inner attribute only as one of today's ([KNOWN_INNER]);
     * - no `include!` or `env!`, and `concat!` only inside a `macro_rules!` body.
     */
    fun checkCrateFile(
        tokens: List<RustToken>,
        enums: Set<String>,
        what: String,
    ) {
        checkNoShadow(tokens, what)
        val macroBodies = macroRulesBodies(tokens)
        for (i in tokens.indices) {
            val t = tokens[i]
            val line = t.line + 1
            val bang = tokens.getOrNull(i + 1)?.isPunct("!") == true
            val pullsInCode = t.kind == RustToken.Kind.IDENT && t.text in setOf("include", "env")
            if (pullsInCode && bang) fail("$what: ${t.text}! on line $line")
            val looseConcat = t.isIdent("concat") && i !in macroBodies
            if (looseConcat && bang) fail("$what: concat! outside a macro_rules! body on line $line")
            if (t.isIdent("extern") && tokens.getOrNull(i + 1)?.isIdent("crate") == true) externCrate(tokens, i, what)
            if (t.isIdent("use")) globImport(tokens, i, enums, what)
            if (t.isPunct("#")) crateAttribute(tokens, i, what)
        }
    }

    /** The names of the enums [tokens] declares. */
    fun enums(tokens: List<RustToken>): Set<String> =
        tokens.indices
            .filter { tokens[it].isIdent("enum") }
            .mapNotNull { tokens.getOrNull(it + 1)?.text }
            .toSet()

    /** The token indices inside every `macro_rules! name { ... }` body. */
    private fun macroRulesBodies(tokens: List<RustToken>): Set<Int> {
        val out = HashSet<Int>()
        for (i in tokens.indices.filter {
            tokens[it].isIdent("macro_rules") &&
                tokens.getOrNull(it + 1)?.isPunct("!") == true
        }) {
            var depth = 0
            var k = i + 3
            do {
                val t = tokens.getOrNull(k) ?: break
                if (t.text in OPENERS && t.kind == RustToken.Kind.PUNCT) depth++
                if (t.text in CLOSERS && t.kind == RustToken.Kind.PUNCT) depth--
                out += k++
            } while (depth > 0)
        }
        return out
    }

    /** `extern crate <name>;` at [at]: only `std` or `alloc`, under exactly today's attributes. */
    private fun externCrate(
        tokens: List<RustToken>,
        at: Int,
        what: String,
    ) {
        val name = tokens.getOrNull(at + 2)?.text
        val shape = tokens.getOrNull(at + 3)?.isPunct(";") == true
        val expected = EXTERN_CRATES[name]
        if (!shape || expected == null || attributesBefore(tokens, at) != expected) {
            fail("$what: an extern crate the reader does not know on line ${tokens[at].line + 1}")
        }
    }

    /** A `use` item at [at] with a glob: only `super`/`self`/`crate` paths, or an enum the crate declares. */
    private fun globImport(
        tokens: List<RustToken>,
        at: Int,
        enums: Set<String>,
        what: String,
    ) {
        val end = (at until tokens.size).firstOrNull { tokens[it].isPunct(";") } ?: fail("$what: a use item with no ;")
        val item = tokens.subList(at + 1, end)
        if (item.none { it.isPunct("*") }) return
        val path = item.joinToString(" ")
        val first = item.firstOrNull()?.text
        val simple = Regex("""[A-Za-z_]\w*( : : [A-Za-z_]\w*)* : : \*""").matches(path)
        val local = first in setOf("super", "self", "crate") || (item.size == 4 && first in enums)
        if (!simple || !local) fail("$what: a glob import the reader does not allow on line ${tokens[at].line + 1}")
    }

    /** An outer or inner attribute at [at]: `macro_use`, `path` and inner attributes only in today's forms. */
    private fun crateAttribute(
        tokens: List<RustToken>,
        at: Int,
        what: String,
    ) {
        val line = tokens[at].line + 1
        val inner = tokens.getOrNull(at + 1)?.isPunct("!") == true
        val open = if (inner) at + 2 else at + 1
        if (tokens.getOrNull(open)?.isPunct("[") != true) fail("$what: a # the reader does not model on line $line")
        val body = attributeBody(tokens, open)
        val text = body.joinToString(" ")
        if (inner) {
            if (text !in KNOWN_INNER) fail("$what: an inner attribute the reader does not know on line $line")
            return
        }
        val unknownPath = body.firstOrNull()?.text == "path" && text !in KNOWN_PATHS
        if (unknownPath) fail("$what: a #[path] the reader does not know on line $line")
        if (body.any { it.isIdent("macro_use") }) {
            val afterAttributes = nextItem(tokens, open)
            val inCrateModule =
                text == "macro_use" && tokens.getOrNull(afterAttributes)?.isIdent("mod") == true &&
                    tokens.getOrNull(afterAttributes + 2)?.isPunct(";") == true
            val alloc =
                text == "cfg_attr ( test , macro_use )" && tokens.getOrNull(afterAttributes)?.isIdent("extern") == true
            if (!inCrateModule && !alloc) fail("$what: a macro_use the reader does not allow on line $line")
        }
    }

    /** The index of the first token after the attribute whose `[` is at [open] and any attributes that follow it. */
    private fun nextItem(
        tokens: List<RustToken>,
        open: Int,
    ): Int {
        var k = open + attributeBody(tokens, open).size + 2
        while (tokens.getOrNull(k)?.isPunct("#") == true && tokens.getOrNull(k + 1)?.isPunct("[") == true) {
            k += attributeBody(tokens, k + 1).size + 3
        }
        return k
    }

    /** The outer attributes directly before the item at [at], in order, each as its joined tokens. */
    private fun attributesBefore(
        tokens: List<RustToken>,
        at: Int,
    ): List<String> {
        val out = ArrayList<String>()
        var end = at - 1
        while (end >= 0 && tokens[end].isPunct("]")) {
            var depth = 0
            var k = end
            do {
                if (tokens[k].isPunct("]")) depth++
                if (tokens[k].isPunct("[")) depth--
                k--
            } while (depth > 0 && k >= 0)
            if (k < 0 || !tokens[k].isPunct("#")) break
            out.add(0, tokens.subList(k + 2, end).joinToString(" "))
            end = k - 1
        }
        return out
    }

    private val OPENERS = setOf("(", "[", "{")
    private val CLOSERS = setOf(")", "]", "}")

    /** Today's `extern crate` items, each with its attributes. */
    private val EXTERN_CRATES: Map<String, List<String>> =
        mapOf(
            "std" to listOf("""cfg ( any ( feature = "std" , test ) )"""),
            "alloc" to listOf("""cfg ( any ( test , feature = "alloc" ) )""", "cfg_attr ( test , macro_use )"),
        )

    /** Today's `#[path]` attributes, both naming a file in `src/`. */
    private val KNOWN_PATHS = setOf("path = \".\"", "path = \"alg_tests.rs\"")

    /** Today's inner attributes (lib.rs and alg_tests.rs), as their tokens. */
    private val KNOWN_INNER =
        setOf(
            "no_std",
            "warn ( elided_lifetimes_in_paths , unnameable_types , unreachable_pub , clippy : : use_self )",
            "deny ( missing_docs , clippy : : as_conversions )",
            "allow ( clippy : : len_without_is_empty , clippy : : manual_let_else , clippy : : new_without_default , " +
                "clippy : : single_match , clippy : : single_match_else , clippy : : type_complexity , clippy : : upper_case_acronyms )",
            "cfg_attr ( webpki_docsrs , feature ( doc_cfg ) )",
            "allow ( clippy : : duplicate_mod )",
        )

    /** The delimiter depth before each token; an unbalanced or mismatched delimiter fails the job. */
    private fun depths(
        tokens: List<RustToken>,
        what: String,
    ): IntArray {
        val stack = ArrayDeque<String>()
        val pairs = mapOf(")" to "(", "]" to "[", "}" to "{")
        val out = IntArray(tokens.size)
        for ((i, t) in tokens.withIndex()) {
            out[i] = stack.size
            if (t.kind != RustToken.Kind.PUNCT) continue
            when (t.text) {
                "(", "[", "{" -> {
                    stack.addLast(t.text)
                }

                ")", "]", "}" -> {
                    if (stack.removeLastOrNull() !=
                        pairs[t.text]
                    ) {
                        fail("$what: unbalanced delimiters on line ${t.line + 1}")
                    }
                }
            }
        }
        if (stack.isNotEmpty()) fail("$what: unbalanced delimiters")
        return out
    }

    /**
     * Every use of the name but its declaration ([declaration]) is a plain expression naming that constant: not a
     * second declaration, an import or a binding (any of which could shadow it where webpki reads it), not inside a
     * `use` item, not path-qualified (another item of that name) and not a macro or a path prefix.
     */
    private fun names(
        tokens: List<RustToken>,
        declaration: Int,
        what: String,
    ) {
        val inUse = BooleanArray(tokens.size)
        var k = 0
        while (k < tokens.size) {
            if (tokens[k].isIdent("use")) {
                while (k < tokens.size && !tokens[k].isPunct(";")) inUse[k++] = true
            }
            k++
        }
        for (i in tokens.indices.filter { tokens[it].isIdent("DISTRUSTED_SPKIS") && it != declaration }) {
            val line = tokens[i].line + 1
            val previous = tokens.getOrNull(i - 1)
            val qualified = previous?.isPunct(":") == true && tokens.getOrNull(i - 2)?.isPunct(":") == true
            val binds = inUse[i] || previous?.text in DECLARING
            if (binds) fail("$what: the name is declared, imported or bound again on line $line")
            val expression = !qualified && tokens.getOrNull(i + 1)?.text in EXPRESSION_ENDS
            if (!expression) fail("$what: the name is used other than as the constant on line $line")
        }
    }

    /** The attribute rules: no inner attribute, and every outer attribute one of [KNOWN_ATTRIBUTES], token for token. */
    private fun attributes(
        tokens: List<RustToken>,
        what: String,
    ) {
        for (i in tokens.indices.filter { tokens[it].isPunct("#") }) {
            val next = tokens.getOrNull(i + 1) ?: fail("$what: a # at the end of the file")
            if (next.isPunct("!")) fail("$what: an inner attribute on line ${next.line + 1}")
            if (!next.isPunct("[")) fail("$what: a # the reader does not model on line ${next.line + 1}")
            val body = attributeBody(tokens, i + 1).joinToString(" ")
            if (body !in KNOWN_ATTRIBUTES) fail("$what: an attribute the reader does not know on line ${next.line + 1}")
        }
    }

    /** The tokens inside the attribute whose `[` is at [open], up to its matching `]` (delimiters are balanced). */
    private fun attributeBody(
        tokens: List<RustToken>,
        open: Int,
    ): List<RustToken> {
        var depth = 0
        var k = open
        do {
            if (tokens[k].isPunct("[")) depth++
            if (tokens[k].isPunct("]")) depth--
            k++
        } while (depth > 0)
        return tokens.subList(open + 1, k - 1)
    }

    /** The list's entries from [from] to its `];`: the paths and the index of each entry's `include_bytes`. */
    private fun entries(
        tokens: List<RustToken>,
        from: Int,
        what: String,
    ): Pair<List<String>, Set<Int>> {
        val paths = ArrayList<String>()
        val at = HashSet<Int>()
        var k = from
        while (true) {
            val t = tokens.getOrNull(k) ?: fail("$what has no closing ];")
            if (t.isPunct("]")) {
                if (tokens.getOrNull(k + 1)?.isPunct(";") != true) fail("$what: the list does not end with ];")
                return paths to at
            }
            val shape = listOf("include_bytes", "!", "(", null, ")", ",")
            for ((n, want) in shape.withIndex()) {
                val got = tokens.getOrNull(k + n) ?: fail("$what has no closing ];")
                if (want != null &&
                    got.text != want
                ) {
                    fail("$what: entry ${paths.size} is not include_bytes!(\"<path>\"),")
                }
            }
            val literal = tokens[k + 3]
            if (literal.kind != RustToken.Kind.LITERAL || !PLAIN_STRING.matches(literal.text)) {
                fail("$what: entry ${paths.size}'s path is not a plain string literal")
            }
            paths += literal.text.substring(1, literal.text.length - 1)
            at += k
            k += shape.size
        }
    }

    /**
     * The macro rules: no `macro_rules!`, no invocation in item position at the top level, and `include_bytes` nowhere but the list's
     * entries ([entryAt]).
     */
    private fun macros(
        tokens: List<RustToken>,
        depth: IntArray,
        entryAt: Set<Int>,
        what: String,
    ) {
        for (i in tokens.indices.filter { tokens[it].kind == RustToken.Kind.IDENT }) {
            val t = tokens[i]
            val line = t.line + 1
            if (t.text == "include_bytes" && i !in entryAt) fail("$what: include_bytes outside the list on line $line")
            val bang = tokens.getOrNull(i + 1)?.isPunct("!") == true
            if (bang && t.text == "macro_rules") fail("$what: macro_rules! on line $line")
            // In item position at the top level a macro can expand to items, a shadowing `include_bytes` or a second
            // list among them; in an expression (`&oid!(...)`) it can only be an expression.
            val topLevelItem = depth[i] == 0 && itemPosition(tokens, pathStart(tokens, i))
            val invocation = bang && opensAfterBang(tokens, i)
            if (invocation && topLevelItem) fail("$what: a macro invocation in item position on line $line")
        }
    }

    private fun opensAfterBang(
        tokens: List<RustToken>,
        i: Int,
    ): Boolean = tokens.getOrNull(i + 2)?.text in setOf("(", "[", "{")

    /** The first token of the path that ends at [i]: `a::b::name` starts at `a`, `::name` at its `::`. */
    private fun pathStart(
        tokens: List<RustToken>,
        i: Int,
    ): Int {
        var k = i
        while (k >= 2 && tokens[k - 1].isPunct(":") && tokens[k - 2].isPunct(":")) {
            k -= 2
            if (k >= 1 && tokens[k - 1].kind == RustToken.Kind.IDENT) k-- else break
        }
        return k
    }

    private fun itemPosition(
        tokens: List<RustToken>,
        i: Int,
    ): Boolean = tokens.getOrNull(i - 1)?.let { it.kind == RustToken.Kind.PUNCT && it.text in ITEM_ENDS } ?: true
}
