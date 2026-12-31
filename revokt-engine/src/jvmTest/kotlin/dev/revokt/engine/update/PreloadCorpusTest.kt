// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.SyncOutcome
import dev.revokt.engine.json.CanonicalJson
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.parse.producer.ExternalCorpus
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Data-path fixture (i)'s first clause over Mozilla's bytes, in the corpus tier (`-Prevokt.corpus`, revokt-corpus v8's
 * `issuer/mozilla-intermediates/`): the intermediates changeset as served on 2026-12-06 (1,903 records) and its bundle
 * `security-state--intermediates.zip`, with no generation loaded → the bundle fetched once, no attachment fetched per
 * record, and 1,903 certificates in the preload set, the three bodies with a space after the `BEGIN` line included.
 * The recording holds no x5u chain, so its records are served signed by this suite's test key, as every changeset of
 * [PreloadFixture] is; the records, the attachments' bytes and the bundle are Mozilla's. [PreloadSyncTest]'s synthetic
 * collection of the same size runs the clause in the PR tier.
 */
internal class PreloadCorpusTest : PreloadFixture() {
    private val dir = "issuer/mozilla-intermediates"

    @Test
    fun `data-path (i) the corpus changeset and its bundle install 1,903 certificates with no attachment fetched`() {
        val corpus =
            ExternalCorpus.dir ?: return println("intermediates: no large corpus on this run (-Prevokt.corpus)")
        val changeset = Json.parse(File(corpus, "$dir/changeset.json").readBytes(), Long.MAX_VALUE) as JsonObject
        val changes = (changeset["changes"] as JsonArray).items.map { it as JsonObject }
        val recorded = checkNotNull((changeset["timestamp"] as JsonInteger).toLongOrNull())
        preload.ts = recorded
        preload.records = changes.map { CanonicalJson.write(it).decodeToString() }
        bundle = File(corpus, "$dir/security-state--intermediates.zip").readBytes()
        val server = preloadServer()
        val run = preloadSync(server, now = ts + hour)
        run.assert(SyncOutcome.INSTALLED)
        assertEquals(mapOf(Dataset.INTERMEDIATES to "$recorded"), run.result.installed)
        assertEquals(1, server.bundleFetches())
        assertEquals(emptyList(), server.attachmentFetches())
        assertEquals(1_903, changes.size)
        val set = preloadSet()
        assertEquals(1_903, set.certificates.size)
        assertEquals(0, set.leftOut)
        assertEquals(1_903, blobs().size)
    }
}
