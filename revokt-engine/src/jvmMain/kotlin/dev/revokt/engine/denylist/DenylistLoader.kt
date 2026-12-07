// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

import dev.revokt.Freshness
import dev.revokt.RevoktLimits
import dev.revokt.SeedSource
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.walker.absorb
import java.io.ByteArrayOutputStream
import java.io.InputStream

/** What [DenylistLoader.load] found on the class path (onecrl.md §3 "Loading"). */
internal sealed interface DenylistLoad {
    /** No class loader has `/revokt/denylist.json`: `DENYLIST` has no generation, and nothing is reported. */
    data object Absent : DenylistLoad

    /** The file loaded: the `DENYLIST` generation for the life of the instance. */
    class Loaded(
        val file: DenylistFile,
    ) : DenylistLoad

    /**
     * The file is there but is ignored (`SEED_UNREADABLE` with `dataset = DENYLIST`): [reason] names the clause it
     * breaks, or the read that threw ([cause]); never the file's contents.
     */
    class Unreadable(
        val reason: String,
        val cause: Throwable? = null,
    ) : DenylistLoad
}

/**
 * Reads the bundled denylist (onecrl.md §3 "Loading"): `/revokt/denylist.json` through `SeedSource`'s own class loader,
 * then the thread context class loader of the calling thread (`start()`'s), the first that has it. Never stored, never
 * synced: `start()` reads it once per instance.
 */
internal object DenylistLoader {
    /** The resource's name, as a class loader reads it (from the root, no leading `/`). */
    const val RESOURCE: String = "revokt/denylist.json"

    /** `SeedSource`'s class loader, then the calling thread's context class loader, in that order, each once. */
    fun loaders(): List<ClassLoader> =
        listOfNotNull(SeedSource::class.java.classLoader, Thread.currentThread().contextClassLoader).distinct()

    /**
     * The file [RESOURCE] in the first of [loaders] that has it ([read]); absent from all of them, [DenylistLoad.Absent].
     */
    fun load(
        loaders: List<ClassLoader> = loaders(),
        maxBytes: Long = RevoktLimits.MAX_JSON_BYTES,
    ): DenylistLoad = read({ openResource(loaders) }, maxBytes)

    /**
     * The file [open] opens (null: there is none, [DenylistLoad.Absent]), read to at most [maxBytes] + 1 bytes and
     * parsed ([DenylistFile.parse]). An open or read that throws is [DenylistLoad.Unreadable]; a fatal error propagates
     * (spec §5.5's catch rule).
     */
    @Suppress("TooGenericExceptionCaught") // onecrl.md §3: a read that throws short of a fatal error is ignored.
    fun read(
        open: () -> InputStream?,
        maxBytes: Long = RevoktLimits.MAX_JSON_BYTES,
    ): DenylistLoad {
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
            failure != null -> DenylistLoad.Unreadable("the file's read threw ${failure::class.java.name}", failure)
            bytes == null -> DenylistLoad.Absent
            else -> parsed(bytes, maxBytes)
        }
    }

    private fun parsed(
        bytes: ByteArray,
        maxBytes: Long,
    ): DenylistLoad =
        try {
            DenylistLoad.Loaded(DenylistFile.parse(bytes, maxBytes))
        } catch (e: DenylistMalformedException) {
            DenylistLoad.Unreadable(e.message)
        }

    /** [RESOURCE] from the first of [loaders] that has it, or null. */
    private fun openResource(loaders: List<ClassLoader>): InputStream? {
        val url = loaders.firstNotNullOfOrNull { it.getResource(RESOURCE) } ?: return null
        // Not url.openStream(): on a jar: URL that caches the JarFile, which keeps the jar locked across an app server's
        // redeploys (as SeedSource's resources).
        return url.openConnection().apply { useCaches = false }.getInputStream()
    }

    /**
     * [file] as the `DENYLIST` generation (onecrl.md §3): `generationId` its `date`, `sourceTimestampMillis` that date
     * at 00:00 UTC, `ARTIFACT_DATE`, not from a seed, no seed format, not pending, the file its own [DatasetGeneration.pathEvidence].
     */
    fun generation(file: DenylistFile): DatasetGeneration =
        DatasetGeneration(
            generationId = file.date,
            freshness = Freshness.ARTIFACT_DATE,
            fromSeed = false,
            sourceTimestampMillis = file.dateMillis,
            seedFormat = null,
            pending = false,
            staleGateOpen = false,
            pathEvidence = file,
        )

    /** [input]'s bytes, up to [maxBytes] + 1: one more than the cap is enough for [DenylistFile.parse] to refuse it. */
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

    private const val BUFFER = 8192
}
