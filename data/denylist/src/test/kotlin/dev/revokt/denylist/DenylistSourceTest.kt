// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail as testFail

/**
 * onecrl.md §3 "What it holds" and fixture (dl3), the sources' strict reading (B173): Chromium's `.inc` by its
 * whole-line grammar, rustls-webpki's `src/verify_cert.rs` by its tokens and lines. `DenylistJobTest` runs the job over
 * the recorded inputs; this class holds the reading's refusals.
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

    @Test
    fun `data-path (dl3) DISTRUSTED_SPKIS is read from its tokens, as rustc compiles it, and in today's shape`() {
        val root = "rustls-webpki-9.9.9/src/"
        val head = "pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &["
        val list = "$head\n    include_bytes!(\"data/a.der\"),\n];\n"

        fun source(text: String) =
            Webpki.distrusted(
                mapOf(
                    root + "verify_cert.rs" to text.encodeToByteArray(),
                    root + "data/a.der" to byteArrayOf(1, 2),
                ),
                "9.9.9",
            )
        assertContentEquals(byteArrayOf(1, 2), source("enum Role {\n    Issuer,\n}\n\n// The list.\n$list").single())
        assertEquals(
            2,
            source(
                "$head\n    // one\n    include_bytes!(\"data/a.der\"),\n    include_bytes!(\"data/a.der\"),\n];\n",
            ).size,
        )
        // Literals, lifetimes, raw strings and comments that look like code are read as what they are.
        val lexed =
            "const C: char = '{';\nconst Q: char = '\\'';\nfn f<'a>(x: &'a str) -> &'a str { x }\n" +
                "const S: &str = \"}//\\\" {\";\nconst R: &str = r#\"\" } \"#;\nconst B: &[u8] = b\"{\";\n/* /* { */ } */\n$list"
        assertEquals(1, source(lexed).size)
        // Today's attributes and expression macros: a known cfg on a finished item, oid! in a constant.
        assertEquals(
            1,
            source("#[cfg(feature = \"alloc\")]\nuse alloc::vec::Vec;\nconst X: &[u8] = &oid!(1, 3);\n$list").size,
        )
        fails("not in the .crate") { source(list.replace("a.der", "b.der")) }
        fails("no plain relative path") { source(list.replace("data/a.der", "../src/data/a.der")) }
        fails("is empty") { source("$head\n];\n") }
        fails("unbalanced delimiters") { source("$head\n    include_bytes!(\"data/a.der\"),\n") }
        fails("entry 0 is not include_bytes!") { source("$head\n    b\"\\x30\",\n];\n") }
        fails(
            "line 2 is not a line of the list grammar",
        ) { source("$head\n    /* x */ include_bytes!(\"data/a.der\"),\n];\n") }
        fails("path is not a plain string literal") { source(list.replace("(\"data/a.der\")", "(r\"data/a.der\")")) }
        fails("not the line $head") { source(list.replace("&[&[u8]] = &[", "&[&[u8]] =\n&[")) }
        fails("0 list declarations") { source(list.replace("pub(crate)", "pub(in crate)")) }
        fails("0 list declarations") { source(ByteArray(0).decodeToString()) }
        fails("0 list declarations") { source(list.prependIndent("// ")) }
        fails("0 list declarations") { source("/* outer /* inner */\n$list*/") }
        fails("0 list declarations") { source("const S: &str = r#\"\n$list\"#;") }
        fails("0 list declarations") { source("const S: &[u8] = br##\"\n$list\"##;") }
        // A second declaration, split across lines or around a comment, is still a second one.
        val again = "declared, imported or bound again"
        fails(again) { source("$list\nconst\nDISTRUSTED_SPKIS: &[&[u8]] = &[];") }
        fails(again) { source("$list\nconst/**/DISTRUSTED_SPKIS: &[&[u8]] = &[];") }
        fails(again) { source("$list\nuse other::X as DISTRUSTED_SPKIS;") }
        // Any shadowing of the name where webpki reads it: an import in a use tree, a binding, a parameter.
        fails(again) { source("$list\nfn f() {\n    use other::{DISTRUSTED_SPKIS};\n}\n") }
        fails(again) { source("$list\nfn f() {\n    let DISTRUSTED_SPKIS: &[&[u8]] = &[];\n}\n") }
        val other = "used other than as the constant"
        fails(other) { source("$list\nfn f(DISTRUSTED_SPKIS: u8) {}\n") }
        fails(other) { source("$list\nfn f() -> &'static [&'static [u8]] {\n    other::DISTRUSTED_SPKIS\n}\n") }
        fails(other) { source("$list\nfn f() {\n    DISTRUSTED_SPKIS!();\n}\n") }
        // The uses webpki makes today: an argument and a field's value.
        val uses =
            "$list\nfn f() {\n    verify(a, DISTRUSTED_SPKIS);\n" +
                "    S { distrusted_spkis: DISTRUSTED_SPKIS, };\n}\n"
        assertEquals(1, source(uses).size)
        // What encloses the list or applies to it: a module, a macro's tokens, an attribute, an inner attribute.
        fails("not at the top level") { source("#[cfg(feature = \"alloc\")]\nmod tests {\n$list}\n") }
        fails("not at the top level") { source("stringify ! {\n$list}\n") }
        fails("not at the top level") { source("const S: &str = stringify ! (\n$list);") }
        fails("follows no finished item") { source("#[inline]\n$list") }
        // Every attribute is one of today's, token for token: no other cfg, no unknown or path-qualified name.
        val unknown = "an attribute the reader does not know"
        fails(unknown) { source("#[cfg(any())]\n$list") }
        fails(unknown) { source("#[cfg /* hidden */ (any())]\nconst X: u8 = 1;\n$list") }
        fails(unknown) { source("#[cfg_attr(any(), allow(dead_code))]\nfn f() {}\n$list") }
        fails(unknown) { source("#[allow(dead_code)]\nfn f() {}\n$list") }
        fails(unknown) { source("#[rewrite]\nfn f() {}\n$list") }
        fails(unknown) { source("#[other::rewrite]\nfn f() {}\n$list") }
        fails(unknown) { source("#[derive(Clone, Copy, Rewrite)]\nstruct S;\n$list") }
        assertEquals(1, source("#[derive(Clone, Copy)]\nstruct S;\n#[inline]\nfn f() {}\n$list").size)
        fails("an inner attribute") { source("#![cfg(any())]\nconst X: u8 = 1;\n$list") }
        fails("an inner attribute") { source("# /* x */ ! [cfg /* y */ (any())]\nconst X: u8 = 1;\n$list") }
        fails("a character the reader does not model") { source("const X: &str = é;\n$list") }
        fails("an unterminated block comment") { source("/* $list") }
        fails("an unterminated raw string") { source("const S: &str = r#\"$list") }
        fails("byte-order mark") { source("\uFEFF$list") }
        fails("carriage return") { source(list.replace("\n", "\r\n")) }
        fails("no src/verify_cert.rs") {
            Webpki.distrusted(mapOf(root + "verify_cert.rs" to list.encodeToByteArray()), "9.9.8")
        }
    }

    @Test
    fun `data-path (dl3) no macro can expand to items or shadow the include_bytes the list calls`() {
        val root = "rustls-webpki-9.9.9/src/"
        val list = "pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &[\n    include_bytes!(\"data/a.der\"),\n];\n"
        val unknown = "an attribute the reader does not know"

        fun source(text: String) =
            Webpki.distrusted(
                mapOf(
                    root + "verify_cert.rs" to text.encodeToByteArray(),
                    root + "data/a.der" to byteArrayOf(1, 2),
                ),
                "9.9.9",
            )
        // Macros that could expand to items or shadow include_bytes.
        fails("macro_rules! on line 1") { source("macro_rules! include_bytes { (\$x:expr) => { b\"\" } }\n$list") }
        fails("include_bytes outside the list on line 1") { source("use other::include_bytes;\n$list") }
        fails("a macro invocation in item position on line 1") { source("define_items! {}\n$list") }
        fails("a macro invocation in item position on line 1") { source("other::define_items!(x);\n$list") }
        fails("a macro invocation in item position on line 1") { source("::other::define_items! {}\n$list") }
        fails(unknown) { source("#[macro_use]\nextern crate other;\n$list") }

        // The crate's other sources may not shadow include_bytes! either.
        fun crateWith(file: String) =
            Webpki.distrusted(
                mapOf(
                    root + "verify_cert.rs" to list.encodeToByteArray(),
                    root + "data/a.der" to byteArrayOf(1),
                    root + "lib.rs" to file.encodeToByteArray(),
                ),
                "9.9.9",
            )
        assertEquals(1, crateWith("const X: &[u8] = include_bytes!(\"x\");\n").size)
        fails("lib.rs: include_bytes is defined or imported") { crateWith("macro_rules! include_bytes { () => {} }\n") }
        fails("lib.rs: include_bytes is defined or imported") { crateWith("pub(crate) use other::include_bytes;\n") }
    }

    @Test
    fun `data-path (dl3) every source of the crate passes the crate-wide allowlist of today's forms`() {
        val root = "rustls-webpki-9.9.9/"
        val list = "pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &[\n    include_bytes!(\"data/a.der\"),\n];\n"

        fun crate(
            lib: String,
            vararg more: Pair<String, String>,
        ) = Webpki.distrusted(
            mapOf(
                root + "src/verify_cert.rs" to list.encodeToByteArray(),
                root + "src/data/a.der" to byteArrayOf(1),
                root + "src/lib.rs" to lib.encodeToByteArray(),
            ) + more.associate { (k, v) -> root + k to v.encodeToByteArray() },
            "9.9.9",
        )
        // Today's forms pass.
        val today =
            "#![no_std]\n#![cfg_attr(webpki_docsrs, feature(doc_cfg))]\n" +
                "#[cfg(any(feature = \"std\", test))]\nextern crate std;\n" +
                "#[cfg(any(test, feature = \"alloc\"))]\n#[cfg_attr(test, macro_use)]\nextern crate alloc;\n" +
                "#[macro_use]\nmod der;\nmacro_rules! oid { () => { concat!(\"a\", \"b\") } }\n" +
                "#[path = \".\"]\nmod tests {\n    use super::*;\n" +
                "    #[path = \"alg_tests.rs\"]\n    mod alg_tests;\n}\n" +
                "fn f() {\n    use Kind::*;\n}\n"
        assertEquals(1, crate(today, "src/x509.rs" to "pub(crate) enum Kind { A }\n").size)
        // Anything else fails.
        for (
        (says, lib) in listOf(
            "a macro_use the reader does not allow" to "#[macro_use]\nextern crate other;\n",
            "a macro_use the reader does not allow" to "#[macro_use]\nmod der {}\n",
            "a macro_use the reader does not allow" to "#[cfg_attr(test, macro_use)]\nmod der;\n",
            "an extern crate the reader does not know" to "extern crate std;\n",
            "an extern crate the reader does not know" to
                "#[cfg(any(feature = \"std\", test))]\nextern crate std as other;\n",
            "an extern crate the reader does not know" to
                "#[cfg(any(feature = \"std\", test))]\nextern crate other;\n",
            "a #[path] the reader does not know" to "#[path = \"../evil.rs\"]\nmod x;\n",
            "a glob import the reader does not allow" to "use other::*;\n",
            "a glob import the reader does not allow" to "use super::{a, *};\n",
            "a glob import the reader does not allow" to "fn f() {\n    use NotAnEnum::*;\n}\n",
            "an inner attribute the reader does not know" to "#![feature(rewrite)]\n",
            "include! on line 1" to "include!(\"other.rs\");\n",
            "env! on line 1" to "const X: &str = env!(\"X\");\n",
            "concat! outside a macro_rules! body" to "const X: &str = concat!(\"a\", \"b\");\n",
            "include_bytes is defined or imported" to "macro_rules! include_bytes { () => {} }\n",
        )
        ) {
            try {
                crate(lib)
                testFail("accepted: $lib")
            } catch (e: DenylistJobException) {
                assertTrue(
                    says in e.message.orEmpty() && "src/lib.rs" in e.message.orEmpty(),
                    "'$says' not in '${e.message}'",
                )
            }
        }
        // And no source outside src/: a build script or any other .rs file.
        fails("the .crate holds build.rs, a source outside src/") { crate("", "build.rs" to "fn main() {}\n") }
        fails(
            "the .crate holds examples/x.rs, a source outside src/",
        ) { crate("", "examples/x.rs" to "fn main() {}\n") }
    }
}
