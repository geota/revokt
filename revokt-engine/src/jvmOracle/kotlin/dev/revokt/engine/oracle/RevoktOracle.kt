// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.oracle

import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.nio.file.Path
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/**
 * The oracle exports of `native/revokt-oracle`'s cdylib over Panama (spec §9.1 "Harness": differential oracles in
 * process; #118): oracle 3a ([x509]), oracle 3b ([locate]) and `canonical_json` ([canonicalJson]), each on one input.
 * Each answers what the CLI's pipe answers for the same input, from the same Rust code: a [Reply] whose code stands for
 * the pipe's status word and whose body is the rest of the pipe's line, except that a `canonical_json` `OK` body is the
 * canonical JSON itself, which the pipe writes base64. [x509Line], [locateLine] and [canonicalJsonLine] rebuild the
 * pipe's line, the format of the recorded goldens. The exports are pure and safe to call from several threads.
 *
 * [library] is the one native artifact this loads, by path (never `System.loadLibrary` or the default lookup), once per
 * JVM for each path; its ABI version must be [ABI_VERSION]. The tests and fuzz targets use [instance], the library the
 * build names in `revokt.oracleLibrary`.
 */
internal class RevoktOracle private constructor(
    library: Path,
) {
    private val abiVersion: MethodHandle
    private val x509: MethodHandle
    private val locate: MethodHandle
    private val canonicalJson: MethodHandle
    private val free: MethodHandle

    init {
        require(ValueLayout.ADDRESS.byteSize() == Long.SIZE_BYTES.toLong()) { "the oracle binding needs a 64-bit JVM" }
        val linker = Linker.nativeLinker()
        val lookup = SymbolLookup.libraryLookup(library, Arena.global())

        fun find(name: String): MemorySegment =
            lookup.find(name).orElseThrow { IllegalArgumentException("$library does not export $name") }

        // size_t is 64 bits on every platform the native job builds (checked above).
        val export =
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
            )
        abiVersion =
            linker.downcallHandle(find("revokt_oracle_abi_version"), FunctionDescriptor.of(ValueLayout.JAVA_INT))
        x509 = linker.downcallHandle(find("revokt_oracle_x509"), export)
        locate = linker.downcallHandle(find("revokt_oracle_locate"), export)
        canonicalJson = linker.downcallHandle(find("revokt_oracle_canonical_json"), export)
        free =
            linker.downcallHandle(
                find("revokt_oracle_free"),
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG),
            )
        val version = abiVersion()
        require(version == ABI_VERSION) { "$library has oracle ABI version $version, the binding reads $ABI_VERSION" }
    }

    /** One export's answer: [code] (`OK`, `REJECTED`, `CANON` or `PANICKED`) and the bytes after the status word. */
    class Reply(
        val code: Int,
        val body: ByteArray,
    ) {
        /** [body] as text: every body but a `canonical_json` `OK` is the UTF-8 rest of the pipe's line. */
        fun text(): String = body.decodeToString()
    }

    /** `revokt_oracle_abi_version`. */
    fun abiVersion(): Int = abiVersion.invoke() as Int

    /** Oracle 3a (`x509-parser` 0.18.1) on [der]: `OK`, `REJECTED` (`ERR`) or `PANICKED`. */
    fun x509(der: ByteArray): Reply = call(x509, der)

    /** Oracle 3b (the §9.2 TLV locator) on [der]: `OK` (`LOCATED`), `REJECTED` (`NOT_LOCATED`), `CANON` or `PANICKED`. */
    fun locate(der: ByteArray): Reply = call(locate, der)

    /**
     * `canonical_json` 0.7.0 on the JSON [text] (spec §7.1): `OK` with the canonical JSON as [Reply.body], or `REJECTED`
     * (`ERR`) or `PANICKED` with serde_json's or canonical_json's message.
     */
    fun canonicalJson(text: ByteArray): Reply = call(canonicalJson, text)

    /** The `revokt-oracle x509` line for [der], as `oracle/3a.tsv` records it after the input's hash. */
    fun x509Line(der: ByteArray): String = line(x509(der), X509_WORDS)

    /** The `revokt-oracle locate` line for [der], as `oracle/3b.tsv` records it after the input's hash. */
    fun locateLine(der: ByteArray): String = line(locate(der), LOCATE_WORDS)

    /** The `revokt-oracle canonical-json` line for [text], as `canonical-json.tsv` records it after the input. */
    fun canonicalJsonLine(text: ByteArray): String {
        val reply = canonicalJson(text)
        return if (reply.code ==
            OK
        ) {
            "OK\t${Base64.getEncoder().encodeToString(reply.body)}"
        } else {
            line(reply, X509_WORDS)
        }
    }

    /** [export] over [input] in a confined arena; the library's buffer is copied and freed before this returns. */
    private fun call(
        export: MethodHandle,
        input: ByteArray,
    ): Reply =
        Arena.ofConfined().use { arena ->
            val inputSegment =
                if (input.isEmpty()) {
                    MemorySegment.NULL
                } else {
                    arena.allocate(input.size.toLong()).copyFrom(MemorySegment.ofArray(input))
                }
            val out = arena.allocate(ValueLayout.ADDRESS)
            val outLength = arena.allocate(ValueLayout.JAVA_LONG)
            val code = export.invoke(inputSegment, input.size.toLong(), out, outLength) as Int
            check(code != INVALID_ARGUMENT) { "the oracle refused its arguments" }
            val buffer = out.get(ValueLayout.ADDRESS, 0)
            val length = outLength.get(ValueLayout.JAVA_LONG, 0)
            try {
                // A panic outside the upstream crate leaves no buffer (null, 0).
                val body =
                    if (buffer ==
                        MemorySegment.NULL
                    ) {
                        ByteArray(0)
                    } else {
                        buffer.reinterpret(length).toArray(ValueLayout.JAVA_BYTE)
                    }
                Reply(code, body)
            } finally {
                free.invoke(buffer, length)
            }
        }

    internal companion object {
        /** The ABI version this binding reads (`revokt_oracle_abi_version`). */
        const val ABI_VERSION = 1

        /** `OK` (3a, `canonical_json`) or `LOCATED` (3b). */
        const val OK = 0

        /** `ERR` (3a, `canonical_json`) or `NOT_LOCATED` (3b). */
        const val REJECTED = 1

        /** `CANON` (3b only). */
        const val CANON = 2

        /** `PANIC`: a caught panic. */
        const val PANICKED = 3

        /** A null pointer or a length over `isize::MAX`; the binding never passes one. */
        private const val INVALID_ARGUMENT = 4

        /** The status word of each code, for 3a and `canonical_json`, and for 3b. */
        private val X509_WORDS = listOf("OK", "ERR", null, "PANIC")
        private val LOCATE_WORDS = listOf("LOCATED", "NOT_LOCATED", "CANON", "PANIC")

        private fun line(
            reply: Reply,
            words: List<String?>,
        ): String {
            val word = checkNotNull(words.getOrNull(reply.code)) { "no status word for code ${reply.code}" }
            return "$word\t${reply.text()}"
        }

        private val loaded = ConcurrentHashMap<Path, RevoktOracle>()

        /** The library at [library], loaded on first use. */
        fun load(library: Path): RevoktOracle =
            loaded.computeIfAbsent(library.toAbsolutePath().normalize()) { RevoktOracle(it) }

        /** The library the build names in the `revokt.oracleLibrary` system property (revokt-engine `jvmOracleTest`). */
        val instance: RevoktOracle by lazy {
            load(
                Path.of(
                    checkNotNull(System.getProperty("revokt.oracleLibrary")) {
                        "revokt.oracleLibrary is not set: run :revokt-engine:jvmOracleTest -Prevokt.native"
                    },
                ),
            )
        }
    }
}
