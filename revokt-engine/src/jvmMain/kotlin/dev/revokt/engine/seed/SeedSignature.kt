// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.seed

import dev.revokt.CrliteChannel
import dev.revokt.MozillaRemoteSettings
import dev.revokt.RevoktLimits
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.seed.parse.SeedArchive
import dev.revokt.engine.seed.parse.SeedFormatException
import dev.revokt.engine.seed.parse.SeedHeader
import dev.revokt.engine.seed.parse.printable
import dev.revokt.engine.walker.restoreInterrupt
import java.io.IOException

/** What [verifySeedSignature] found. */
internal sealed interface SeedSignature {
    /**
     * The seed's content signature verifies, at its signed `<ts>`, [timestampMillis]; and, for a seed that carries a
     * OneCRL part (`onecrl/records.json`, onecrl.md §2), that part's verifies too, at its own [oneCrlTimestampMillis].
     */
    class Verified(
        val timestampMillis: Long,
        val oneCrlTimestampMillis: Long? = null,
    ) : SeedSignature {
        override fun toString(): String =
            "Verified($timestampMillis${oneCrlTimestampMillis?.let { ", OneCRL $it" } ?: ""})"
    }

    /** It does not, for [detail]. */
    class Refused(
        val detail: String,
    ) : SeedSignature {
        override fun toString(): String = "Refused($detail)"
    }
}

/**
 * The weekly job's floor check of the last released seed (#308; `seedTimestamp<Channel>` in data/seed): only the
 * parts of a seed load that do not depend on the seed format, as Firefox's `RemoteSettingsClient` re-verifies its local
 * data before it ignores an older changeset (`_importChanges`), so that a `seedFormat` bump, a stricter schema or a new
 * `filterFormat` never strands the job, which needs only a trusted `<ts>`:
 * - `seed.json` is a JSON object whose `channel` is the name of [channel] ([headerChannel]: the engine's JSON reader and
 *   [CrliteChannel]; no other member is read, so a later `seed.json` shape never strands the job);
 * - `records.json`, `signature` and `x5u.pem` under the loader's caps, then [verifySignedRecords], the loader's own
 *   steps 2 to 4: the x5u chain inside the archive validated to [source]'s pins, the raw content signature over
 *   `records.json`, the canonical payload, which gives the `<ts>`, and the x5u validity at that `<ts>`.
 *
 * - when the archive holds `onecrl/records.json` (a `seedFormat` 2 seed's OneCRL part, onecrl.md §2), its
 *   `onecrl/signature` and `onecrl/x5u.pem` too, under the same caps, and [verifySignedRecords] over them: the part's
 *   own `<ts>`, the job's OneCRL floor. Whether the entry is there is read from the archive, never from `seed.json`.
 *
 * The archive is read by [SeedArchive], which every seed load reads it with, without [SeedArchive.requireFixed]'s
 * layout check. No clock is read. Every refusal is [SeedSignature.Refused], any throwable included, an
 * `OutOfMemoryError` too, as the loader catches every throwable (§6.5); a thread's interrupt is kept.
 */
@Suppress("TooGenericExceptionCaught") // §6.5: as every loader task, it catches Throwable.
internal fun verifySeedSignature(
    seed: SeedSource,
    channel: CrliteChannel,
    source: MozillaRemoteSettings,
    verifier: SignatureVerifier,
): SeedSignature {
    val caps =
        listOf(
            SeedArchive.SEED_JSON to SeedHeader.MAX_BYTES,
            SeedArchive.RECORDS to RevoktLimits.MAX_JSON_BYTES,
            SeedArchive.SIGNATURE to SeedLoader.MAX_SIGNATURE_BYTES,
            SeedArchive.X5U to RevoktLimits.MAX_X5U_BYTES,
        )
    return try {
        val archive = SeedArchive.open(seed::open) ?: return SeedSignature.Refused("there is no archive")
        val missing = caps.firstOrNull { archive.entry(it.first) == null }
        if (missing != null) return SeedSignature.Refused("the archive holds no ${missing.first}")
        val bytes = HashMap<String, ByteArray>()
        archive.read(caps.map { (name, cap) -> checkNotNull(archive.entry(name)) to cap }) { e, b -> bytes[e.name] = b }
        val seedChannel = headerChannel(bytes.getValue(SeedArchive.SEED_JSON))
        if (seedChannel != channel) return SeedSignature.Refused("the seed is for $seedChannel, not $channel")
        val signed =
            verifySignedRecords(
                bytes.getValue(SeedArchive.RECORDS),
                bytes.getValue(SeedArchive.SIGNATURE),
                bytes.getValue(SeedArchive.X5U),
                source.pinnedRootSpkis,
                verifier,
            )
        SeedSignature.Verified(signed.timestamp, oneCrlTimestamp(archive, source, verifier))
    } catch (e: SeedFormatException) {
        SeedSignature.Refused(e.message ?: e.toString())
    } catch (e: IOException) {
        SeedSignature.Refused("reading the archive failed: $e")
    } catch (t: Throwable) {
        restoreInterrupt(t)
        SeedSignature.Refused("the check threw: $t")
    }
}

/**
 * The signed `<ts>` of [archive]'s OneCRL part, verified as [verifySeedSignature] verifies the CRLite part, or null when
 * the archive holds no `onecrl/records.json`. A part missing its signature or x5u entry is a [SeedFormatException].
 */
private fun oneCrlTimestamp(
    archive: SeedArchive,
    source: MozillaRemoteSettings,
    verifier: SignatureVerifier,
): Long? {
    archive.entry(SeedArchive.ONECRL_RECORDS) ?: return null
    val caps =
        listOf(
            SeedArchive.ONECRL_RECORDS to RevoktLimits.MAX_JSON_BYTES,
            SeedArchive.ONECRL_SIGNATURE to SeedLoader.MAX_SIGNATURE_BYTES,
            SeedArchive.ONECRL_X5U to RevoktLimits.MAX_X5U_BYTES,
        )
    val wanted = caps.map { (name, cap) -> (archive.entry(name) ?: unreadable("the archive holds no $name")) to cap }
    val bytes = HashMap<String, ByteArray>()
    archive.read(wanted) { e, b -> bytes[e.name] = b }
    return verifySignedRecords(
        bytes.getValue(SeedArchive.ONECRL_RECORDS),
        bytes.getValue(SeedArchive.ONECRL_SIGNATURE),
        bytes.getValue(SeedArchive.ONECRL_X5U),
        source.pinnedRootSpkis,
        verifier,
    ).timestamp
}

/** The [CrliteChannel] that `seed.json`'s [bytes] name as `channel`; anything else is a [SeedFormatException]. */
private fun headerChannel(bytes: ByteArray): CrliteChannel {
    val root =
        try {
            Json.parse(bytes, SeedHeader.MAX_BYTES)
        } catch (e: JsonParseException) {
            unreadable("seed.json is not JSON: ${e.message}")
        }
    val name =
        ((root as? JsonObject)?.get("channel") as? JsonString)?.value
            ?: unreadable("seed.json has no string channel")
    return CrliteChannel.entries.firstOrNull { it.name == name }
        ?: unreadable("seed.json's channel ${printable(name)} is not a channel")
}

private fun unreadable(message: String): Nothing = throw SeedFormatException(message)
