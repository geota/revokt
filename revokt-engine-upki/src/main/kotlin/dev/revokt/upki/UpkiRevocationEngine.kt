// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.upki

import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.FilterFormat
import dev.revokt.GenerationFiles
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.engine.c2sp.C2spIndex
import dev.revokt.engine.c2sp.IndexFormatException
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.keepFirst
import dev.revokt.engine.walker.restoreInterrupt
import java.io.IOException
import java.io.UncheckedIOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.Volatile

/**
 * The CI-only upki engine (test-plan.md §9.3): a [RevocationEngine] over upki's library API through
 * `native/revokt-upki-shim`, the second engine of the cross-engine suite. Never published.
 *
 * - [prepare] writes the generation's files verbatim into a fresh directory under the work directory (upki reads them
 *   from `<cache-dir>/revocation/`), writes a TOML config whose `cache-dir` is that directory, and opens a shim handle
 *   over it; the [PreparedGeneration] owns the handle and the directory, and its `query` runs `revokt_upki_check`.
 * - [PreparedGeneration.close] discards it: its handle is freed and its directory deleted once the queries in flight on
 *   it leave (a per-handle in-flight counter).
 * - A generation that is not discarded is kept until [close], replaced or not, since a reader may still hold it: one
 *   native handle and one directory each, a cost only this CI-only engine takes. [close] waits for in-flight queries at
 *   most [RevoktLimits.ENGINE_CLOSE_DRAIN], then releases every one; a release that throws does not keep the others
 *   from theirs, and a handle a query is still on is freed when that query leaves.
 * - A query passes the extracted triple to upki unchanged and maps upki's result by the fixed table ([toCrlite]): an
 *   empty SCT list reaches upki, which answers `NOT_COVERED` (spec §3.2, one class with `NO_SCTS`). It throws nothing
 *   but a fatal error.
 * - A generation's coverage end is read from `index.bin` by revokt's own reader.
 *
 * [prepare] throws [IllegalArgumentException] for a format outside [formats] or a malformed `index.bin`, and
 * [IllegalStateException] after [close] or when the shim refuses the config.
 */
@RevoktInternalApi
public class UpkiRevocationEngine internal constructor(
    private val shim: UpkiShim,
    private val workDir: Path,
    private val drainMillis: Long,
    /** What [close] keeps its releases' throws in. */
    private val failures: () -> Failures = ::Failures,
) : RevocationEngine {
    /** An engine over the shim at [library] (the one native artifact it loads), with generations under [workDir]. */
    public constructor(library: Path, workDir: Path) :
        this(PanamaUpkiShim.load(library), workDir, RevoktLimits.ENGINE_CLOSE_DRAIN)

    /** Queries in flight, with [CLOSING] set once close() starts (as the Kotlin engine counts them). */
    private val gate = AtomicInteger(0)
    private val closeOnce = AtomicBoolean(false)

    @Volatile private var closed = false
    private val drained = CountDownLatch(1)

    /** Every generation prepared here and not discarded: close() releases them all. */
    private val held: MutableSet<Prepared> = ConcurrentHashMap.newKeySet()

    override val formats: Set<FilterFormat> =
        buildSet {
            add(FilterFormat.V3)
            add(FilterFormat.V4)
        }

    /** `"upki"`, the `engineName` of its `ENGINE_ERROR` findings (test-plan.md §9.3). */
    override val name: String get() = "upki"

    private val closing: Boolean get() = gate.get() and CLOSING != 0

    override fun prepare(generation: GenerationFiles): PreparedGeneration {
        check(!closing) { "the engine is closed" }
        require(generation.format in formats) { "the engine does not read ${generation.format}" }
        val coverageEnd = coverageEnd(generation.bytes(INDEX))
        val dir = Files.createTempDirectory(workDir, "upki-")
        var prepared: Prepared? = null
        try {
            val cache = Files.createDirectory(dir.resolve(CACHE_SUBDIR))
            for (name in generation.names) {
                // GenerationFiles admits only index.bin and C2SP filenames; checked again, as they become paths.
                require(name == INDEX || C2spIndex.isFilename(name)) { "'$name' is not a C2SP filename" }
                Files.write(cache.resolve(name), generation.bytes(name), CREATE_NEW, WRITE)
            }
            val config = dir.resolve(CONFIG)
            val toml = "cache-dir = ${tomlString(dir.toString())}\n\n[revocation]\nfetch-url = \"$FETCH_URL\"\n"
            Files.writeString(config, toml, CREATE_NEW, WRITE)
            // Before the native handle exists: a failed allocation of it afterwards would strand the handle.
            val freeing = Failures()
            val opened = shim.configNew(config)
            check(opened.code == UpkiResult.OK && opened.handle != 0L) {
                "revokt_upki_config_new answered ${opened.code} for ${generation.generationId}"
            }
            prepared = Prepared(this, generation.generationId, Handle(shim, opened.handle, dir, freeing), coverageEnd)
            held += prepared
            // A close() that started meanwhile may have released the generations it saw: release this one too.
            if (closing) {
                prepared.release()
                error("the engine is closed")
            }
            return prepared
        } finally {
            if (prepared == null) deleteTree(dir)
        }
    }

    /** A generation's [answer] through the close gate. */
    private inline fun gated(answer: () -> CrliteQueryResult): CrliteQueryResult {
        val entered = gate.incrementAndGet()
        try {
            if (entered and CLOSING != 0) return CrliteQueryResult.ENGINE_ERROR
            val result = answer()
            // A query still running when close() stopped waiting answers ENGINE_ERROR, whatever it found (spec §3.2).
            return if (closed) CrliteQueryResult.ENGINE_ERROR else result
        } finally {
            leave()
        }
    }

    private fun leave() {
        if (gate.decrementAndGet() == CLOSING) drained.countDown()
    }

    /**
     * Idempotent. Refuses new queries at once, waits for in-flight ones at most the drain limit, then releases every
     * generation held. An interrupt ends the wait early and stays set; close() never throws for it.
     * Every generation is released even when one's release throws: the first fatal throw, else the first throw, leaves
     * close() at the end, with the others suppressed ([Failures]).
     */
    override fun close() {
        if (closeOnce.get()) return
        // Before close() commits: a failed allocation of it afterwards would strand every handle.
        val failures = failures()
        if (!closeOnce.compareAndSet(false, true)) return
        val inFlight = gate.addAndGet(CLOSING) - CLOSING
        try {
            if (inFlight > 0) drained.await(drainMillis, TimeUnit.MILLISECONDS)
        } catch (ignored: InterruptedException) {
            Thread.currentThread().interrupt()
        } finally {
            closed = true
            releaseHeld(failures)
        }
    }

    private fun releaseHeld(failures: Failures) {
        for (generation in held) failures.run { generation.release() }
        failures.primary?.let { throw it }
    }

    private class Prepared(
        val engine: UpkiRevocationEngine,
        override val generationId: String,
        val handle: Handle,
        override val coverageEndMillis: Long?,
    ) : PreparedGeneration {
        @Volatile private var discarded = false

        override fun query(q: CrliteQuery): CrliteQueryResult =
            engine.gated {
                if (discarded) {
                    CrliteQueryResult.ENGINE_ERROR
                } else {
                    handle.query(q) ?: CrliteQueryResult.ENGINE_ERROR
                }
            }

        /** Frees the handle and deletes the directory once in-flight queries drain. Idempotent. */
        fun release() {
            engine.held -= this
            handle.release()
        }

        override fun close() {
            discarded = true
            release()
        }

        override fun toString(): String = "PreparedGeneration($generationId)"
    }

    /**
     * What a series of steps that must all run threw: [primary] is the first fatal error ([isFatal]), else the first
     * throw, with the others suppressed in it ([record]). Running out of memory while recording is a throw too: it never
     * replaces a fatal error, nor keeps a later step from running.
     */
    internal class Failures(
        private val record: (Throwable, Throwable) -> Unit = Throwable::addSuppressed,
    ) {
        var primary: Throwable? = null
            private set

        @Suppress("TooGenericExceptionCaught") // Kept, so that later steps still run; the caller decides.
        inline fun run(step: () -> Unit) {
            try {
                step()
            } catch (t: Throwable) {
                add(t)
            }
        }

        fun add(t: Throwable) {
            restoreInterrupt(t)
            val earlier = primary
            val replaces = earlier == null || (isFatal(t) && !isFatal(earlier))
            primary = if (replaces) keepFirst(t, earlier, record) else keepFirst(earlier, t, record)
        }
    }

    /**
     * One shim handle and its directory, with the queries in flight on it: [release] frees the handle and deletes the
     * directory at once when none is in flight, else when the last one leaves. A query that arrives after [release]
     * is refused (null).
     */
    private class Handle(
        private val shim: UpkiShim,
        private val address: Long,
        private val dir: Path,
        /** [free]'s, allocated before the native handle: an allocation that failed in [free] would strand it. */
        private val freeing: Failures,
    ) {
        /** In-flight queries, with [RELEASED] set once release() runs. */
        private val gate = AtomicInteger(0)
        private val releasing = AtomicBoolean(false)
        private val freed = AtomicBoolean(false)

        /**
         * upki's answer mapped by the fixed table, or null after [release]; ENGINE_ERROR when the native call throws. The
         * free a [release] left to this query as the last one out never changes the answer: a throw of it is dropped. A
         * fatal error of either propagates.
         */
        fun query(q: CrliteQuery): CrliteQueryResult? {
            val failures = Failures()
            var result: CrliteQueryResult? = null
            if (gate.incrementAndGet() and RELEASED == 0) {
                failures.run { result = check(q) }
                if (failures.primary != null) result = CrliteQueryResult.ENGINE_ERROR
            }
            failures.run { leave() }
            failures.primary?.let { if (isFatal(it)) throw it }
            return result
        }

        private fun check(q: CrliteQuery): CrliteQueryResult {
            val scts = q.scts.map { UpkiShim.Sct(it.logId, it.timestampMillis) }
            return toCrlite(shim.check(address, q.serial, q.issuerSpkiHash, scts))
        }

        private fun leave() {
            if (gate.decrementAndGet() == RELEASED) free()
        }

        fun release() {
            if (releasing.compareAndSet(false, true) && gate.getAndAdd(RELEASED) == 0) free()
        }

        private fun free() {
            if (!freed.compareAndSet(false, true)) return
            freeing.run { shim.configFree(address) }
            freeing.run { deleteTree(dir) }
            freeing.primary?.let { throw it }
        }
    }

    internal companion object {
        private const val CLOSING = 1 shl 30
        private const val RELEASED = 1 shl 30
        private const val INDEX = "index.bin"
        private const val CONFIG = "config.toml"

        /** upki's `Config::revocation_cache_dir`: `<cache-dir>/revocation`. */
        const val CACHE_SUBDIR = "revocation"

        /** upki's default `fetch-url`; required by its config, never used (the shim is built without `fetch`). */
        const val FETCH_URL = "https://upki.rustls.dev/revocation/"

        /**
         * upki's result mapped by test-plan.md §9.3's fixed table: the three `UPKI_REVOCATION_*` statuses as named,
         * `UPKI_ERR_REVOCATION_NO_DATA` (76) as `NO_DATA`, and every other code, `UPKI_ERR_PANICKED` and `UPKI_OK`
         * included, as `ENGINE_ERROR`.
         */
        fun toCrlite(code: Int): CrliteQueryResult =
            when (code) {
                UpkiResult.REVOCATION_NOT_COVERED -> CrliteQueryResult.NOT_COVERED
                UpkiResult.REVOCATION_REVOKED -> CrliteQueryResult.REVOKED
                UpkiResult.REVOCATION_NOT_REVOKED -> CrliteQueryResult.NOT_REVOKED
                UpkiResult.ERR_REVOCATION_NO_DATA -> CrliteQueryResult.NO_DATA
                else -> CrliteQueryResult.ENGINE_ERROR
            }

        /**
         * The latest coverage `high` in [index] (revokt's C2SP reader), unsigned, clamped to [Long.MAX_VALUE] as the
         * Kotlin engine clamps it; null when no log is covered.
         */
        @Suppress("UnreachableCode") // detekt resolves types without friend paths, so C2spIndex reads as unresolved.
        fun coverageEnd(index: ByteArray): Long? {
            val file =
                try {
                    C2spIndex.read(index)
                } catch (e: IndexFormatException) {
                    throw IllegalArgumentException("malformed $INDEX: ${e.message}", e)
                }
            val high =
                file.logs.values
                    .flatten()
                    .maxOfOrNull { it.window.high } ?: return null
            return if (high > Long.MAX_VALUE.toULong()) Long.MAX_VALUE else high.toLong()
        }

        /** [s] as a TOML basic string. */
        fun tomlString(s: String): String =
            buildString {
                append('"')
                for (c in s) {
                    when {
                        c == '"' -> append("\\\"")
                        c == '\\' -> append("\\\\")
                        c < ' ' || c == '\u007f' -> append("\\u%04x".format(c.code))
                        else -> append(c)
                    }
                }
                append('"')
            }

        /** Deletes [dir] and everything under it; best effort, as a directory left behind holds only test data. */
        fun deleteTree(dir: Path) {
            if (!Files.exists(dir)) return
            try {
                Files.walk(dir).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
            } catch (ignored: IOException) {
                // Left behind under the caller's work directory.
            } catch (ignored: UncheckedIOException) {
                // The same, from the walk's own stream.
            }
        }
    }
}
