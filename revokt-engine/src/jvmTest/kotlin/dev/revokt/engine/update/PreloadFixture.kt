// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.MozillaRemoteSettings
import dev.revokt.engine.fetch.FetchLimits
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.response
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.preload.PreloadSet
import dev.revokt.engine.seed.parse.TestZip
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import okio.ByteString.Companion.toByteString
import java.util.Base64
import kotlin.test.assertNotNull

/**
 * The scripted intermediates collection of the preload tests (spec §7.4, test-plan.md data-path fixture (i)): records
 * whose attachments are placeholder CA certificates in PEM ([Pre]), served one by one under the attachment base and
 * together in the bundle `bundles/security-state--intermediates.zip`, synced by [IntermediatesDatasetSync] alone over
 * `intermediates/all/`. Every certificate is a [TestCert] with an invented name and a placeholder key: none is a real
 * CA's, and nothing here verifies a signature.
 */
internal open class PreloadFixture : MultiDatasetFixture() {
    protected val intermediates: StoreLayout =
        IntermediatesDatasetSync.layout(
            storage,
            FetchLimits().maxJsonBytes,
            8_192,
        )
    protected val bundleUrl = "${attachments}bundles/security-state--intermediates.zip"

    init {
        snapshot.publish(
            GenerationSnapshot(
                0,
                mapOf(
                    Dataset.CRLITE to DatasetGeneration(null, null, false, null, null, false, false),
                    Dataset.INTERMEDIATES to DatasetGeneration(null, null, false, null, null, false, false),
                ),
                null,
            ),
        )
    }

    /** One intermediates record: its attachment [body] served at [location], its signed [size] and [hash]. */
    protected class Pre(
        val id: String,
        val body: ByteArray,
        val lastModified: Long,
        val size: Long = body.size.toLong(),
        val hash: String = body.toByteString().sha256().hex(),
        val extra: String = "",
    ) {
        val location = "security-state-staging/intermediates/$id.pem"

        fun json(): String =
            """{"id":"$id","last_modified":$lastModified,"derHash":"AAAA",$extra"attachment":{"filename":""" +
                """"$id.pem","hash":"$hash","size":$size,"location":"$location","mimetype":"application/x-pem-file"}}"""
    }

    /** The [n]th placeholder CA certificate: its own name and key bytes, strict DER, never signed. */
    protected fun certificate(
        n: Int,
        outerAlgorithm: ByteArray? = null,
    ): ByteArray {
        val spki =
            TestDer.seq(
                TestDer.seq(TestDer.oid("1.2.840.10045.2.1"), TestDer.oid("1.2.840.10045.3.1.7")),
                TestDer.tlv(0x03, TestDer.bytes(0x00, 0x04) + n.toString().encodeToByteArray()),
            )
        val subject = TestCert.name("Placeholder Intermediate CA $n")
        return if (outerAlgorithm == null) {
            TestCert(subject = subject, spki = spki).der
        } else {
            TestCert(subject = subject, spki = spki, outerAlgorithm = outerAlgorithm).der
        }
    }

    protected fun pemOf(
        vararg ders: ByteArray,
        begin: String = "-----BEGIN CERTIFICATE-----",
    ): ByteArray =
        ders
            .joinToString("") {
                "$begin\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(it) +
                    "\n-----END CERTIFICATE-----\n"
            }.encodeToByteArray()

    /** The [n]th record, at `<ts>` [at], its body the [n]th certificate in PEM. */
    protected fun pre(
        n: Int,
        at: Long = ts,
    ): Pre = Pre("00000000-0000-4000-8000-${n.toString().padStart(12, '0')}", pemOf(certificate(n)), at)

    /** The collection's records, its served bodies and its bundle (null: the bundle URL answers 404). */
    protected var pres: List<Pre> = (1..3).map { pre(it) }
        set(value) {
            field = value
            preload.records = value.map { it.json() }
        }
    protected var bundle: ByteArray? = null

    /** The bodies served per record, by location: each record's own body unless a test changes one. */
    protected val replaced = HashMap<String, ByteArray>()

    init {
        preload.records = pres.map { it.json() }
    }

    /** The bundle of [records]: for each, its body under its id and an unread `<id>.meta.json`, as Mozilla's holds. */
    protected fun bundleOf(
        records: List<Pre> = pres,
        configure: TestZip.() -> Unit = {},
    ): ByteArray {
        val zip = TestZip()
        for (r in records) {
            zip.add(r.id, r.body)
            zip.add("${r.id}.meta.json", """{"id":"${r.id}"}""".encodeToByteArray())
        }
        return zip.apply(configure).bytes()
    }

    /** The scripted server: `monitor/changes`, the intermediates changeset, its attachments and its bundle. */
    protected fun preloadServer(): Server {
        val server = server()
        preload.serve(server)
        server.prefixed[attachments] = ::attachment
        return server
    }

    private fun attachment(request: FetchRequest): FetchResponse {
        if (request.url == bundleUrl) return bundle?.let { response(200, it) } ?: response(404)
        val location = request.url.removePrefix(attachments)
        val body = replaced[location] ?: pres.firstOrNull { it.location == location }?.body
        return body?.let { response(200, it) } ?: response(404)
    }

    protected fun preloadSync(
        server: Server,
        now: Long = server.ts + hour,
        limits: FetchLimits = FetchLimits(),
        store: StoreLayout = intermediates,
        remote: MozillaRemoteSettings = sources,
    ): SyncRun =
        RemoteSettingsSync(
            listOf(
                IntermediatesDatasetSync(
                    client(server.fetcher, remote, limits).forDataset(Dataset.INTERMEDIATES),
                    store,
                    snapshot,
                    logger,
                ),
            ),
            verifier,
            logger,
        ).syncOnce(now)

    protected fun Server.attachmentFetches(): List<String> = attachmentRequests().filter { it != bundleUrl }

    protected fun Server.bundleFetches(): Int = attachmentRequests().count { it == bundleUrl }

    protected fun preloadSet(): PreloadSet = assertNotNull(generation(Dataset.INTERMEDIATES).preload)

    protected fun preloadUpdater(now: Long = ts + hour): UpdaterRecord =
        (intermediates.updater(now) as? StoreRead.Found)?.value?.record ?: UpdaterRecord()

    protected fun preloadLive(): String? = (intermediates.pointer() as? StoreRead.Found)?.value?.live

    /** The blob keys stored under `intermediates/all/blobs/`. */
    protected fun blobs(): Set<String> = intermediates.blobNames()
}
