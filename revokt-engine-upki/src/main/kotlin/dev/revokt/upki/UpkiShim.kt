// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.upki

import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.nio.file.Path
import java.util.concurrent.ConcurrentHashMap

/**
 * The three functions of `native/revokt-upki-shim` (spec §3 module table): the engine's only native calls, behind an
 * interface so the lifecycle and the result mapping are tested with a stub as well as over the real shim. A handle is
 * the address of the shim's `revokt_upki_config`; 0 is no handle.
 */
internal interface UpkiShim {
    /** `revokt_upki_config_new` over the TOML config at [configPath]: upki's result code and, on `UPKI_OK`, the handle. */
    fun configNew(configPath: Path): Opened

    /** `revokt_upki_config_free`. */
    fun configFree(handle: Long)

    /** `revokt_upki_check`: one of upki's `upki_result` codes. */
    fun check(
        handle: Long,
        serial: ByteArray,
        issuerSpkiHash: ByteArray,
        scts: List<Sct>,
    ): Int

    /** [code] and, when it is `UPKI_OK`, [handle]. */
    class Opened(
        val code: Int,
        val handle: Long,
    )

    /** One SCT as the shim's `revokt_upki_sct` holds it. */
    class Sct(
        val logId: ByteArray,
        val timestampMillis: Long,
    )
}

/** upki's `upki_result` codes the engine reads (upki v1.0.1 `ffi.rs`). */
internal object UpkiResult {
    const val OK = 0
    const val REVOCATION_NOT_COVERED = 1
    const val REVOCATION_REVOKED = 2
    const val REVOCATION_NOT_REVOKED = 3
    const val ERR_PANICKED = 19

    /** `UPKI_ERR_REVOCATION_NO_DATA` (`Error::NoData`), outside the `UPKI_REVOCATION_*` range. */
    const val ERR_REVOCATION_NO_DATA = 76
}

/**
 * The shim over Panama: [library] is the one native artifact it loads, by path (never `System.loadLibrary` or the
 * default lookup), once per JVM for each path, and it must export the shim's three functions.
 */
internal class PanamaUpkiShim private constructor(
    library: Path,
) : UpkiShim {
    private val configNew: MethodHandle
    private val configFree: MethodHandle
    private val check: MethodHandle

    init {
        require(ValueLayout.ADDRESS.byteSize() == Long.SIZE_BYTES.toLong()) { "the upki shim needs a 64-bit JVM" }
        val linker = Linker.nativeLinker()
        val lookup = SymbolLookup.libraryLookup(library, Arena.global())

        fun find(name: String): MemorySegment =
            lookup.find(name).orElseThrow { IllegalArgumentException("$library does not export $name") }
        configNew =
            linker.downcallHandle(
                find("revokt_upki_config_new"),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
            )
        configFree =
            linker.downcallHandle(find("revokt_upki_config_free"), FunctionDescriptor.ofVoid(ValueLayout.ADDRESS))
        // size_t is 64 bits on every platform the nightly builds (checked above).
        check =
            linker.downcallHandle(
                find("revokt_upki_check"),
                FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                ),
            )
    }

    override fun configNew(configPath: Path): UpkiShim.Opened =
        Arena.ofConfined().use { arena ->
            val out = arena.allocate(ValueLayout.ADDRESS)
            val code = configNew.invoke(arena.allocateFrom(configPath.toString()), out) as Int
            val handle = if (code == UpkiResult.OK) out.get(ValueLayout.ADDRESS, 0).address() else 0L
            UpkiShim.Opened(code, handle)
        }

    override fun configFree(handle: Long) {
        configFree.invoke(MemorySegment.ofAddress(handle))
    }

    override fun check(
        handle: Long,
        serial: ByteArray,
        issuerSpkiHash: ByteArray,
        scts: List<UpkiShim.Sct>,
    ): Int =
        Arena.ofConfined().use { arena ->
            require(issuerSpkiHash.size == HASH_BYTES) { "an issuer SPKI hash is $HASH_BYTES bytes" }
            val serialSegment =
                if (serial.isEmpty()) {
                    MemorySegment.NULL
                } else {
                    arena.copyOf(serial)
                }
            val hashSegment = arena.copyOf(issuerSpkiHash)
            val sctSegment =
                if (scts.isEmpty()) {
                    MemorySegment.NULL
                } else {
                    arena.allocate(SCT, scts.size.toLong()).also { array ->
                        scts.forEachIndexed { i, sct ->
                            require(sct.logId.size == HASH_BYTES) { "a CT log id is $HASH_BYTES bytes" }
                            val at = SCT.byteSize() * i
                            MemorySegment.copy(sct.logId, 0, array, ValueLayout.JAVA_BYTE, at, HASH_BYTES)
                            array.set(ValueLayout.JAVA_LONG, at + TIMESTAMP_OFFSET, sct.timestampMillis)
                        }
                    }
                }
            check.invoke(
                MemorySegment.ofAddress(handle),
                serialSegment,
                serial.size.toLong(),
                hashSegment,
                sctSegment,
                scts.size.toLong(),
            ) as Int
        }

    internal companion object {
        private const val HASH_BYTES = 32
        private const val TIMESTAMP_OFFSET = 32L

        /** A native copy of [bytes], freed with the arena. */
        private fun Arena.copyOf(bytes: ByteArray): MemorySegment =
            allocate(bytes.size.toLong()).copyFrom(MemorySegment.ofArray(bytes))

        /** `revokt_upki_sct`: `#[repr(C)] { log_id: [u8; 32], timestamp: u64 }`, 40 bytes, 8-aligned. */
        val SCT: MemoryLayout =
            MemoryLayout.structLayout(
                MemoryLayout.sequenceLayout(HASH_BYTES.toLong(), ValueLayout.JAVA_BYTE).withName("log_id"),
                ValueLayout.JAVA_LONG.withName("timestamp"),
            )

        private val loaded = ConcurrentHashMap<Path, PanamaUpkiShim>()

        /** The shim at [library], loaded on first use. */
        fun load(library: Path): PanamaUpkiShim =
            loaded.computeIfAbsent(library.toAbsolutePath().normalize()) { PanamaUpkiShim(it) }
    }
}
