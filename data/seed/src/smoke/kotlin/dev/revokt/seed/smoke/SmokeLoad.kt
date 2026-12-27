// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.seed.smoke

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.HttpFetcher
import dev.revokt.MozillaRemoteSettings
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipInputStream
import kotlin.system.exitProcess

/**
 * The seed jar's smoke load (#145; `smokeLoadSeed<Channel>`): `--channel compat|default`. A `Revokt` on the class path
 * of revokt-jsse and the seed jar alone, through the public builder, in the sole-seed `ENFORCE` configuration (the
 * bundled seed, no fetching source, so `MozillaRemoteSettings.DEFAULT`'s pins and no network): `start()` throws on a seed
 * that is absent or unreadable, and the published state must then name the seed's generation. `--format` is the
 * `seedFormat` the build wrote, which the bundled `seed.json` must name. Exit 0 on success, 1 otherwise.
 */
fun main(args: Array<String>) {
    val list = args.toList()
    val channel = channelOf(list).takeIf { args.size == 4 } ?: usage("--channel compat|default --format 1|2")
    val format = formatOf(list.drop(2)) ?: usage("--channel compat|default --format 1|2")
    exitProcess(smokeLoad(channel, format) { })
}

/**
 * The check path's smoke load (`smokeLoadTestSeed`): `--channel compat --pin-file <file>`, the seed jar built from the
 * committed test-signed fixture. The test root is pinned on a configured Remote Settings source (a seed's x5u chain
 * ends in the configured source's pins), whose fetcher fails every request, so nothing reaches the network and the
 * first sync fails; the seed must still be the generation the engine holds.
 */
object TestPinSmokeLoad {
    @JvmStatic
    fun main(args: Array<String>) {
        val list = args.toList()
        val use = "--channel compat --format 1|2 --pin-file <file>"
        val channel = channelOf(list.take(2)) ?: usage(use)
        val format = formatOf(list.drop(2).take(2)) ?: usage(use)
        if (list.size != 6 || list[4] != "--pin-file") usage(use)
        val pin =
            Files
                .readString(Path.of(list[5]))
                .trim()
                .chunked(2)
                .map { it.toInt(16).toByte() }
                .toByteArray()
        val source =
            MozillaRemoteSettings.DEFAULT
                .newBuilder()
                .pinnedRootSpkiSha256s(listOf(pin))
                .build()
        exitProcess(
            smokeLoad(channel, format) {
                remoteSettings(source)
                http(HttpFetcher { throw IOException("the smoke load never fetches") })
            },
        )
    }
}

/**
 * Starts a `Revokt` on the bundled seed of [channel], configured by [configure]; 0 when the seed is live and its
 * `seed.json` names [format], the `seedFormat` the build wrote.
 */
fun smokeLoad(
    channel: CrliteChannel,
    format: Int,
    configure: Revokt.Builder.() -> Unit,
): Int {
    if (SeedSource.bundled().resolve(channel) == null) {
        System.err.println("smoke: no /revokt/seed-${channel.name.lowercase()}.zip on the class path")
        return 1
    }
    val named = bundledFormat(channel)
    if (named != format) {
        System.err.println("smoke: the bundled seed.json names seedFormat $named, not the $format the build wrote")
        return 1
    }
    val revokt =
        Revokt
            .builder()
            .channel(channel)
            .seed(SeedSource.bundled())
            .enforcement(Enforcement.ENFORCE)
            .apply(configure)
            .build()
    return revokt.use {
        try {
            it.start()
        } catch (e: IllegalStateException) {
            System.err.println("smoke: start() refused the seed: ${e.message}")
            return 1
        }
        // What handshakes read: the state publishes a generation id only once the snapshot holds the generation.
        val id =
            runBlocking {
                withTimeoutOrNull(AWAIT_MILLIS) {
                    it.state.mapNotNull { state -> state.dataStates[Dataset.CRLITE]?.generationId }.first()
                }
            }
        if (id == null) {
            System.err.println("smoke: no generation became live within $AWAIT_MILLIS ms")
            return 1
        }
        System.err.println("smoke: the seed is live: $id")
        if (Regex("""\d+/.+""").matches(id)) 0 else 1
    }
}

private fun channelOf(args: List<String>): CrliteChannel? =
    if (args.size >= 2 &&
        args[0] == "--channel"
    ) {
        CrliteChannel.entries.firstOrNull { it.name.lowercase() == args[1] }
    } else {
        null
    }

/** `--format 1|2` at the head of [args], or null. */
private fun formatOf(args: List<String>): Int? =
    if (args.size >= 2 && args[0] == "--format") args[1].toIntOrNull()?.takeIf { it == 1 || it == 2 } else null

/**
 * The `seedFormat` the bundled archive of [channel]'s `seed.json` names, read with `java.util.zip`: its top-level integer
 * member ([seedFormatOf]); null when there is none.
 */
private fun bundledFormat(channel: CrliteChannel): Int? {
    val name = "revokt/seed-${channel.name.lowercase()}.zip"
    val archive = Thread.currentThread().contextClassLoader.getResourceAsStream(name) ?: return null
    return ZipInputStream(archive).use { zip ->
        generateSequence { zip.nextEntry }.firstOrNull { it.name == "seed.json" } ?: return null
        seedFormatOf(zip.readBytes().decodeToString())
    }
}

private fun usage(text: String): Nothing {
    System.err.println("usage: $text")
    exitProcess(2)
}

private const val AWAIT_MILLIS = 60_000L
