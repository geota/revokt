// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import okio.Source
import okio.source
import java.net.URL

/**
 * Where a seed archive comes from (spec §4, §6.5). The loader re-opens it on every start task and on every seed
 * re-check of a sync without a fetching source, so a replaced archive is picked up. Reading the archive is the loader's.
 * The sources are [none], [of], [fromResource] and [bundled]; a file is `JvmSeedSource.fromPath`. A resource is looked up
 * through `SeedSource`'s own class loader, then the thread context class loader captured when the source is created
 * (app servers), in that order, on every open.
 */
public class SeedSource private constructor(
    private val opening: SeedOpening,
) {
    /**
     * A fresh stream over the archive, or null when there is none to open; a throw means it is there but unreadable.
     * Okio never appears in a public signature.
     */
    internal fun open(): Source? = opening.open()

    /** True for [none], the explicit opt-out: no seed source at all, whatever the channel. */
    @RevoktInternalApi
    public val isNone: Boolean get() = opening === NoSeed

    /**
     * This source for [channel]: `bundled()` becomes the channel's `/revokt/seed-<channel>.zip`, or null when the
     * classpath has none (no seed source); any other source is itself. Called when the `Revokt` is built.
     */
    @RevoktInternalApi
    public fun resolve(channel: CrliteChannel): SeedSource? =
        opening.resolve(channel)?.let { if (it === opening) this else SeedSource(it) }

    public companion object {
        /** A source over [opening]. The constructor is private because Java can call an `internal` one. */
        @JvmSynthetic
        internal fun over(opening: SeedOpening): SeedSource = SeedSource(opening)

        /** No seed: an explicit opt-out of the bundled default. Opens null. */
        @JvmStatic
        public fun none(): SeedSource = SeedSource(NoSeed)

        /**
         * The archive [opener] opens, re-opened on every start task and seed re-check (an asset pack, a downloaded
         * seed). A null stream means there is no archive to open. The stream must honour thread interrupts:
         * `Revokt.close()` cancels a load by interrupting the loader, then waits, without a deadline, for it to return.
         */
        @JvmStatic
        public fun of(opener: SeedOpener): SeedSource = SeedSource { opener.open()?.source() }

        /**
         * The class-path resource [path] (`/revokt/seed-compat.zip`; a leading `/` is optional, since a class loader
         * reads every name from the root). Absent from both class loaders, it opens null; present but unreadable, it
         * throws.
         */
        @JvmStatic
        public fun fromResource(path: String): SeedSource =
            SeedSource(ResourceOpening(path.removePrefix("/"), loaders()))

        /**
         * The seed artifact on the class path, `/revokt/seed-<channel>.zip` from `revokt-seed-<channel>` (spec §6.5),
         * resolved for the configured channel when the `Revokt` is built; with no such resource there is no seed
         * source. The default when no seed is configured. Opened before it is resolved, it throws
         * [IllegalStateException].
         */
        @JvmStatic
        public fun bundled(): SeedSource = SeedSource(BundledOpening(loaders()))

        private fun loaders(): List<ClassLoader> =
            listOfNotNull(SeedSource::class.java.classLoader, Thread.currentThread().contextClassLoader).distinct()
    }
}

/** How a [SeedSource] opens its archive; [resolve] binds a channel-dependent source to a channel. */
internal fun interface SeedOpening {
    fun open(): Source?

    fun resolve(channel: CrliteChannel): SeedOpening? = this
}

/** [SeedSource.none]'s opening: opens nothing. One object, so [SeedSource.isNone] is an identity check. */
private object NoSeed : SeedOpening {
    override fun open(): Source? = null
}

/**
 * A class-path resource, looked up in [loaders] in order on every open. Presence is `getResource`, and the stream is the
 * URL's own, so a resource that is present but cannot be read throws (an unreadable seed) rather than opening null.
 */
internal class ResourceOpening(
    private val name: String,
    private val loaders: List<ClassLoader>,
) : SeedOpening {
    // Not url.openStream(): on a jar: URL that caches the JarFile, which keeps the seed jar locked across an app
    // server's redeploys.
    override fun open(): Source? =
        url()
            ?.openConnection()
            ?.apply { useCaches = false }
            ?.getInputStream()
            ?.source()

    private fun url(): URL? = loaders.firstNotNullOfOrNull { it.getResource(name) }

    /** Whether a class loader has the resource now. */
    fun exists(): Boolean = url() != null
}

/**
 * `SeedSource.bundled()` before a channel is known. Building the `Revokt` resolves it; opening it unresolved is a wiring
 * bug and throws, so it surfaces as an unreadable seed rather than as no seed.
 */
internal class BundledOpening(
    private val loaders: List<ClassLoader>,
) : SeedOpening {
    override fun open(): Source? =
        error("SeedSource.bundled() was opened before resolve(channel): resolve it for the configured channel first")

    override fun resolve(channel: CrliteChannel): SeedOpening? =
        ResourceOpening("revokt/seed-${channel.name.lowercase()}.zip", loaders).takeIf { it.exists() }
}
