// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

import dev.revokt.Dataset
import dev.revokt.RevoktLimits
import dev.revokt.SeedSource
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.walker.absorb
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.URL

/** What a [BundledLoader] found on the class path (onecrl.md §3 "Loading"). */
internal sealed interface BundledLoad<out T> {
    /** No class loader has the file: its dataset has no generation, and nothing is reported. */
    data object Absent : BundledLoad<Nothing>

    /** The file loaded: its dataset's generation for the life of the instance. */
    class Loaded<out T>(
        val file: T,
    ) : BundledLoad<T>

    /**
     * The file is there but is ignored (`SEED_UNREADABLE` with its dataset): [reason] names the clause it breaks, or the
     * read that threw ([cause]); never the file's contents.
     */
    class Unreadable(
        val reason: String,
        val cause: Throwable? = null,
    ) : BundledLoad<Nothing>
}

/**
 * Reads one bundled file (onecrl.md §3 "Loading"), [dataset]'s: [resource], its name as a class loader reads it (from the
 * root, no leading `/`), through `SeedSource`'s own class loader, then the thread context class loader of the calling
 * thread (`start()`'s), the first that has it. Never stored, never synced: `start()` reads it once per instance.
 */
internal abstract class BundledLoader<T>(
    val dataset: Dataset,
    val resource: String,
) {
    /** The file in at most the given number of bytes, or a [BundledMalformedException]. */
    protected abstract fun parse(
        bytes: ByteArray,
        maxBytes: Long,
    ): T

    /** [file] as [dataset]'s generation. */
    abstract fun generation(file: T): DatasetGeneration

    /** What loaded, for the log: the file's date and size. */
    abstract fun describe(file: T): String

    /** The file in the first loader that has it; acquire the fallback loader only when needed. */
    fun load(
        primary: () -> ClassLoader? = { SeedSource::class.java.classLoader },
        fallback: () -> ClassLoader? = { Thread.currentThread().contextClassLoader },
        maxBytes: Long = RevoktLimits.MAX_JSON_BYTES,
    ): BundledLoad<T> =
        read({
            // Not url.openStream(): on a jar: URL that caches the JarFile, which keeps the jar locked across an
            // app server's redeploys (as SeedSource's resources).
            url(primary, fallback)?.openConnection()?.apply { useCaches = false }?.getInputStream()
        }, maxBytes)

    /**
     * For configuration validation, look up the resource without opening it. A lookup failure is not proof of
     * absence: let start's guarded read report the unreadable source (onecrl.md §3).
     */
    @Suppress("TooGenericExceptionCaught") // As read: a nonfatal lookup failure is an unreadable source.
    fun hasSource(
        primary: () -> ClassLoader? = { SeedSource::class.java.classLoader },
        fallback: () -> ClassLoader? = { Thread.currentThread().contextClassLoader },
    ): Boolean =
        try {
            url(primary, fallback) != null
        } catch (t: Throwable) {
            absorb(t)
            true
        }

    private fun url(
        primary: () -> ClassLoader?,
        fallback: () -> ClassLoader?,
    ): URL? {
        val first = primary()
        return first?.getResource(resource) ?: fallback()?.takeUnless { it === first }?.getResource(resource)
    }

    /**
     * The file [open] opens (null: there is none, [BundledLoad.Absent]), read to at most [maxBytes] + 1 bytes and
     * parsed ([parse]). An open, read or parse that throws is [BundledLoad.Unreadable]; a fatal error propagates
     * (spec §5.5's catch rule).
     */
    @Suppress("TooGenericExceptionCaught") // onecrl.md §3: a read that throws short of a fatal error is ignored.
    fun read(
        open: () -> InputStream?,
        maxBytes: Long = RevoktLimits.MAX_JSON_BYTES,
        parse: (ByteArray, Long) -> T = ::parse,
    ): BundledLoad<T> {
        var failure: Throwable? = null
        val bytes =
            try {
                open()?.use { readCapped(it, maxBytes) }
            } catch (t: Throwable) {
                absorb(t)
                failure = t
                null
            }
        return when {
            failure != null -> BundledLoad.Unreadable("the file's read threw ${failure::class.java.name}", failure)
            bytes == null -> BundledLoad.Absent
            else -> parsed(bytes, maxBytes, parse)
        }
    }

    @Suppress("TooGenericExceptionCaught") // Same §5.5 boundary as the resource read.
    private fun parsed(
        bytes: ByteArray,
        maxBytes: Long,
        parse: (ByteArray, Long) -> T,
    ): BundledLoad<T> =
        try {
            BundledLoad.Loaded(parse(bytes, maxBytes))
        } catch (e: BundledMalformedException) {
            BundledLoad.Unreadable(e.message)
        } catch (t: Throwable) {
            absorb(t)
            BundledLoad.Unreadable("the file's parse threw ${t::class.java.name}", t)
        }

    /** [input]'s bytes, up to [maxBytes] + 1: one more than the cap is enough for a parse to refuse it. */
    private fun readCapped(
        input: InputStream,
        maxBytes: Long,
    ): ByteArray {
        val limit = maxBytes + 1
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(BUFFER)
        var total = 0L
        while (total < limit) {
            val n = input.read(buffer, 0, minOf(BUFFER.toLong(), limit - total).toInt())
            if (n < 0) break
            out.write(buffer, 0, n)
            total += n
        }
        return out.toByteArray()
    }

    private companion object {
        const val BUFFER = 8192
    }
}
