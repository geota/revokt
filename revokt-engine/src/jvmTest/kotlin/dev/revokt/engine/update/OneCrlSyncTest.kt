// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.RevoktLimits
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.json
import dev.revokt.engine.fetch.ok
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.json.CanonicalJson
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.onecrl.OneCrlSet
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.walker.Cert
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.verify.JcaFixtures
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * onecrl.md §2, the OneCRL dataset of a Remote Settings source (`OneCrlSyncTest`; fixtures (oc1) to (oc4) and (oc6)): the
 * `onecrl` collection synced after `CRLITE` in every sync by [OneCrlDatasetSync], verified as §7.1 verifies any
 * collection, read as Firefox reads it, stored under `onecrl/all/` as the generation file alone, and published with its
 * [OneCrlSet] as the `ONECRL` path evidence.
 */
internal class OneCrlSyncTest : MultiDatasetFixture() {
    private val oneCrlLayout =
        OneCrlDatasetSync.layout(storage, RevoktLimits.MAX_JSON_BYTES, RevoktLimits.MAX_CHANGESET_RECORDS)

    private val issuer = TestCert.name("Placeholder Issuing CA")
    private val key = WalkerCerts.rsaKey()

    /** A certificate under [issuer] with [serial], its subject [subject]. */
    private fun cert(
        serial: ByteArray,
        subject: ByteArray = TestCert.name("leaf.example"),
    ): Cert =
        WalkerCerts.cert(
            TestCert(serial = TestDer.tlv(0x02, serial), issuer = issuer, subject = subject, spki = key.spki).der,
        )

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    /** A record listing [issuer] and [serial], modified at [at], with [extra] members. */
    private fun listed(
        id: String,
        serial: ByteArray,
        at: Long = ts,
        extra: String = "",
    ): String =
        """{"id":"$id","issuerName":"${b64(issuer)}","last_modified":$at,"serialNumber":"${b64(serial)}"$extra}"""

    init {
        snapshot.publish(
            GenerationSnapshot(
                0,
                mapOf(
                    Dataset.CRLITE to DatasetGeneration(null, null, false, null, null, false, false),
                    Dataset.ONECRL to DatasetGeneration(null, null, false, null, null, false, false),
                ),
            ),
        )
        oneCrl.records = listOf(listed("o1", byteArrayOf(0x01)))
    }

    private fun syncBoth(
        server: Server,
        now: Long = server.ts + hour,
    ): SyncRun {
        oneCrl.serve(server)
        val crlite = client(server.fetcher, sources)
        return RemoteSettingsSync(
            listOf(
                CrliteDatasetSync(crlite, store, UpdateFixtures.TestEngine(), snapshot, logger),
                OneCrlDatasetSync(crlite.forDataset(Dataset.ONECRL), oneCrlLayout, snapshot, logger),
            ),
            verifier,
            logger,
        ).syncOnce(now)
    }

    /** One source over [server] whose handlers live across its syncs, as the runtime's do. */
    private fun source(server: Server): RemoteSettingsSync {
        oneCrl.serve(server)
        val crlite = client(server.fetcher, sources)
        return RemoteSettingsSync(
            listOf(
                CrliteDatasetSync(crlite, store, UpdateFixtures.TestEngine(), snapshot, logger),
                OneCrlDatasetSync(crlite.forDataset(Dataset.ONECRL), oneCrlLayout, snapshot, logger),
            ),
            verifier,
            logger,
        )
    }

    /** What a failed OneCRL sync must leave as it was: the served generation, the pointer and updater.json's fields. */
    private fun oneCrlState(): List<Any?> {
        val updater = record(oneCrlLayout)
        val entry = updater.sources[source.sourceId]
        return listOf(
            generation(Dataset.ONECRL),
            (oneCrlLayout.pointer() as? StoreRead.Found)?.value,
            updater.watermarkMillis,
            entry?.lastVerifiedLastModified,
            entry?.lastVerifiedAtMillis,
            updater.datasetVerifiedPollAtMillis,
            updater.datasetLastSuccessAtMillis,
            oneCrlLayout.generationNames(),
        )
    }

    private fun evidence(): OneCrlSet = assertIs<OneCrlSet>(generation(Dataset.ONECRL).pathEvidence)

    private fun warnings(): List<String> =
        recording.messages.filter { it.first == LogLevel.WARN && "give no entry" in it.second }.map { it.second }

    @Test
    fun `data-path (oc1) both collections install, with just the OneCRL generation file under all`() {
        val now = ts + hour
        val run = syncBoth(server(), now)
        assertEquals(
            listOf(SyncOutcome.INSTALLED, null, null, setOf(Dataset.CRLITE, Dataset.ONECRL)),
            run.result.summary(),
        )
        assertEquals("$ts", run.result.installed[Dataset.ONECRL])
        // onecrl/all/ holds generation files, current and updater.json only: no blobs, no index.bin.
        val keys = storage.names().filter { it.startsWith("onecrl/") }
        assertEquals(
            setOf("onecrl/all/current", "onecrl/all/updater.json"),
            keys.filterNot { it.startsWith("onecrl/all/generations/") }.toSet(),
            "$keys",
        )
        assertEquals(1, keys.count { it.startsWith("onecrl/all/generations/") })
        val live = generation(Dataset.ONECRL)
        assertEquals("$ts", live.generationId)
        assertEquals(Freshness.LAST_VERIFIED_POLL, live.freshness)
        assertEquals(now, live.sourceTimestampMillis, "a LAST_VERIFIED_POLL generation ages from its verified poll")
        assertEquals(ts, live.signedTimestampMillis)
        assertEquals(false to null, live.fromSeed to live.seedFormat)
        // Published with the evidence its records give.
        assertEquals(listOf<String?>("o1"), evidence().hits(listOf(cert(byteArrayOf(0x01))), 0))
        assertEquals(emptyList(), evidence().hits(listOf(cert(byteArrayOf(0x02))), 0))
        assertEquals(ts, record(oneCrlLayout).watermarkMillis)
        assertEquals(now, record(oneCrlLayout).datasetVerifiedPollAtMillis)
    }

    @Test
    fun `data-path (oc1) only OneCRL changes and CRLite stays UNCHANGED after a 304`() {
        syncBoth(server()).assert(SyncOutcome.INSTALLED)
        oneCrl.ts = ts + hour
        oneCrl.records = oneCrl.records + listed("o2", byteArrayOf(0x02), at = ts + hour)
        val server = server()
        val run = syncBoth(server, now = ts + 2 * hour)
        assertEquals(listOf(SyncOutcome.INSTALLED, null, null, setOf(Dataset.ONECRL)), run.result.summary())
        val requests = server.fetcher.requests
        val crlite = requests.single { it.url.startsWith(server.changesetUrl) }
        assertEquals("\"$ts\"", crlite.headers["If-None-Match"], "CRLite's conditional changeset request")
        assertTrue(server.attachmentRequests().isEmpty())
        assertTrue(requests.none { it.url == "$base/" }, "no server-root request")
        // OneCRL is LAST_VERIFIED_POLL: its _since request carries no If-None-Match.
        val oneCrlRequest = requests.single { it.url.startsWith(oneCrl.url) }
        assertTrue(requests.takeWhile { it != oneCrlRequest }.none { it.url == x5u }, "no x5u for CRLite's 304")
        assertEquals("${oneCrl.url}&_since=$ts", oneCrlRequest.url)
        assertNull(oneCrlRequest.headers["If-None-Match"])
        assertEquals("${ts + hour}", generation(Dataset.ONECRL).generationId)
        assertEquals(listOf<String?>("o2"), evidence().hits(listOf(cert(byteArrayOf(0x02))), 0))
        assertEquals(listOf<String?>("o1"), evidence().hits(listOf(cert(byteArrayOf(0x01))), 0))
    }

    @Test
    fun `data-path (oc2) one valid record beside records that give no entry installs with it, the count logged once`() {
        oneCrl.records =
            listOf(
                listed("valid", byteArrayOf(0x01)),
                """{"id":"neither","last_modified":$ts}""",
                """{"id":"one-member","issuerName":"${b64(issuer)}","last_modified":$ts}""",
                """{"id":"unpadded","issuerName":"${b64(issuer)}","last_modified":$ts,"serialNumber":"AQ"}""",
                """{"id":"short-hash","last_modified":$ts,"pubKeyHash":"${b64(
                    ByteArray(31),
                )}","subject":"${b64(issuer)}"}""",
                // The issuer-and-serial form does not decode: no fall back to its valid subject and key.
                """{"id":"no-fallback","issuerName":"%%%%","last_modified":$ts,"pubKeyHash":"${b64(
                    key.spki.sha(),
                )}",""" +
                    """"serialNumber":"AQ==","subject":"${b64(TestCert.name("leaf.example"))}"}""",
            )
        syncBoth(server()).assert(SyncOutcome.INSTALLED)
        assertEquals(1, evidence().size)
        assertEquals(listOf<String?>("valid"), evidence().hits(listOf(cert(byteArrayOf(0x01))), 0))
        // The no-fallback record's subject and key match this certificate: not hit.
        assertEquals(emptyList(), evidence().hits(listOf(cert(byteArrayOf(0x09))), 0))
        assertEquals(1, warnings().size, "${recording.messages}")
        assertTrue("5 of 6 records" in warnings().single(), warnings().single())
    }

    @Test
    fun `data-path (oc2) a cert-revocations changeset served for onecrl installs with no entries`() {
        oneCrl.records = listOf(full.json(), delta.json())
        syncBoth(server()).assert(SyncOutcome.INSTALLED)
        assertEquals(0, evidence().size)
        assertTrue("2 of 2 records" in warnings().single(), warnings().single())
    }

    /**
     * §7.1's earlier steps refuse these before the schema: a change that is not an object is not the changeset envelope
     * (`CHANGESET_MALFORMED`), and a record with no string id that is not a tombstone has no canonical payload
     * (`SIGNATURE_INVALID`). Either fails ONECRL alone, the CRLite install of the same sync kept. A tombstone with no
     * string id reaches the schema (`SCHEMA_REJECTED`, the test after these).
     */
    private fun failsAlone(
        stopReason: SyncStopReason,
        body: String,
    ) {
        oneCrl.answer = { ok(body) }
        val run = syncBoth(server())
        assertEquals(
            listOf(SyncOutcome.FAILED, stopReason, Dataset.ONECRL, setOf(Dataset.CRLITE)),
            run.result.summary(),
        )
        assertNull(generation(Dataset.ONECRL).generationId)
        assertEquals(ts, record(store).watermarkMillis, "the CRLite install stands")
        for (s in listOf(store, oneCrlLayout)) assertEquals(1, entry(s).consecutiveFailures, s.root)
        assertNull(record(oneCrlLayout).watermarkMillis)
        assertTrue(oneCrlLayout.generationNames().isEmpty())
    }

    @Test
    fun `data-path (oc2) a change that is not an object fails ONECRL alone, the CRLite install kept`() {
        failsAlone(
            SyncStopReason.CHANGESET_MALFORMED,
            """{"changes":[1],"timestamp":$ts,"metadata":{"signatures":[]}}""",
        )
    }

    @Test
    fun `data-path (oc2) a record with no string id fails ONECRL alone, the CRLite install kept`() {
        failsAlone(
            SyncStopReason.SIGNATURE_INVALID,
            """{"changes":[{"id":1,"last_modified":$ts}],"timestamp":$ts,"metadata":{"signatures":""" +
                """[{"x5u":"$x5u","signature":"${"A".repeat(128)}","mode":"p384ecdsa"}]}}""",
        )
    }

    /** Autograph's signature over [records] as they stand, whatever `ContentSignature` makes of them. */
    private fun signedAsServed(
        records: List<String>,
        at: Long,
    ): String {
        val payload = """{"data":[${records.joinToString(",")}],"last_modified":"$at"}"""
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
            JcaFixtures.sign(
                "SHA384withECDSAinP1363Format",
                leafKey.private,
                "Content-Signature:\u0000".encodeToByteArray() + CanonicalJson.write(json(payload)),
            ),
        )
    }

    @Test
    fun `data-path (oc2) each refused collection leaves the live ONECRL as it was beside a CRLite install`() {
        val server = Server()
        server.overrides[monitor] = { ok(listed("cert-revocations" to server.ts, "onecrl" to oneCrl.ts)) }
        val sync = source(server)
        sync.syncOnce(ts + hour).assert(SyncOutcome.INSTALLED)
        val before = oneCrlState()
        val valid = oneCrl.records

        /** Both collections changed at [at], an hour before the sync. */
        fun syncAt(at: Long): SyncRun {
            server.ts = at
            oneCrl.ts = at
            oneCrl.serve(server)
            return sync.syncOnce(at + hour)
        }

        fun body(
            changes: List<String>,
            at: Long,
        ) = """{"changes":[${changes.joinToString(",")}],"timestamp":$at,"metadata":{"signatures":""" +
            """[{"x5u":"$x5u","signature":"${signedAsServed(changes, at)}","mode":"p384ecdsa"}]}}"""
        val cases =
            listOf<Triple<String, SyncStopReason, (Long) -> Unit>>(
                Triple("a change that is not an object", SyncStopReason.CHANGESET_MALFORMED) { at ->
                    oneCrl.answer = { ok(body(valid + "1", at)) }
                },
                // Signed over the records as served, so only the missing canonical payload refuses it.
                Triple("a record with no string id", SyncStopReason.SIGNATURE_INVALID) { at ->
                    oneCrl.answer = { ok(body(valid + """{"id":1,"last_modified":$at}""", at)) }
                },
                Triple("a tombstone with no string id", SyncStopReason.SCHEMA_REJECTED) { at ->
                    oneCrl.answer = null
                    oneCrl.records = valid + """{"deleted":true,"last_modified":$at}"""
                },
            )
        for ((n, case) in cases.withIndex()) {
            val (name, stopReason, refuse) = case
            val at = ts + (n + 1) * day
            refuse(at)
            val run = syncAt(at)
            assertEquals(
                listOf(SyncOutcome.FAILED, stopReason, Dataset.ONECRL, setOf(Dataset.CRLITE)),
                run.result.summary(),
                name,
            )
            assertEquals(before, oneCrlState(), name)
            assertEquals(at, record(store).watermarkMillis, "$name: the CRLite install stands")
            for (s in listOf(store, oneCrlLayout)) assertEquals(n + 1, entry(s).consecutiveFailures, "$name: ${s.root}")
        }
        // The control: the same source with a collection that passes installs, signed as the cases are.
        val at = ts + 9 * day
        val good = valid + listed("o2", byteArrayOf(0x02), at = at)
        oneCrl.answer = { ok(body(good, at)) }
        syncAt(at).assert(SyncOutcome.INSTALLED)
        assertEquals("$at", generation(Dataset.ONECRL).generationId)
    }

    @Test
    fun `data-path (oc3) 2,000 disabled records apply and issuer and serial take precedence`() {
        val leaf = TestCert.name("leaf.example")
        val both =
            """{"id":"zz-both","issuerName":"${b64(issuer)}","last_modified":$ts,""" +
                """"pubKeyHash":"${b64(key.spki.sha())}","serialNumber":"${b64(byteArrayOf(0x7e))}",""" +
                """"subject":"${b64(leaf)}"}"""
        val disabled =
            (0 until 2_000).map { i ->
                listed(
                    "r%04d".format(i),
                    byteArrayOf(0x10, (i shr 8).toByte(), i.toByte()),
                    extra = ""","enabled":false""",
                )
            }
        oneCrl.records = disabled + both
        assertTrue(oneCrl.records.size > RevoktLimits.MAX_CHANGESET_RECORDS)
        syncBoth(server()).assert(SyncOutcome.INSTALLED)
        assertEquals(2_001, evidence().size)
        assertEquals(listOf<String?>("r1999"), evidence().hits(listOf(cert(byteArrayOf(0x10, 0x07, 0xcf.toByte()))), 0))
        // Matching only its subject and key, the leaf is not hit by the record with both forms; its serial is.
        assertEquals(emptyList(), evidence().hits(listOf(cert(byteArrayOf(0x09), leaf)), 0))
        assertEquals(listOf<String?>("zz-both"), evidence().hits(listOf(cert(byteArrayOf(0x7e), leaf)), 0))
        assertTrue(warnings().isEmpty())
    }

    @Test
    fun `data-path (oc4) a OneCRL changeset older than its watermark is ROLLBACK_REFUSED for ONECRL alone`() {
        syncBoth(server()).assert(SyncOutcome.INSTALLED)
        oneCrl.ts = ts - hour
        oneCrl.records = listOf(listed("o0", byteArrayOf(0x05), at = ts - hour))
        // A newer CRLite changeset beside it: the CRLite part installs.
        val server = Server(ts = ts + hour)
        server.overrides[monitor] = { ok(listed("cert-revocations" to ts + hour, "onecrl" to oneCrl.ts)) }
        val run = syncBoth(server, now = ts + 2 * hour)
        assertEquals(
            listOf(SyncOutcome.SKIPPED, SyncStopReason.ROLLBACK_REFUSED, Dataset.ONECRL, setOf(Dataset.CRLITE)),
            run.result.summary(),
        )
        assertEquals("$ts", generation(Dataset.ONECRL).generationId)
        assertEquals(ts, record(oneCrlLayout).watermarkMillis)
        assertEquals(ts + hour, record(store).watermarkMillis)
    }

    @Test
    fun `a verified UNCHANGED restarts the OneCRL age, and the next install prunes past previous`() {
        syncBoth(server()).assert(SyncOutcome.INSTALLED)
        syncBoth(server(), now = ts + 3 * hour).assert(SyncOutcome.UNCHANGED)
        assertEquals(ts + 3 * hour, generation(Dataset.ONECRL).sourceTimestampMillis)
        assertEquals(ts + 3 * hour, record(oneCrlLayout).datasetVerifiedPollAtMillis)
        for (step in 1..2) {
            oneCrl.ts = ts + step * hour
            oneCrl.records = oneCrl.records + listed("n$step", byteArrayOf(step.toByte()), at = oneCrl.ts)
            syncBoth(server(), now = ts + (3 + step) * hour).assert(SyncOutcome.INSTALLED)
        }
        val pointer = assertIs<StoreRead.Found<dev.revokt.engine.store.Pointer>>(oneCrlLayout.pointer()).value
        assertEquals(setOfNotNull(pointer.live, pointer.previous), oneCrlLayout.generationNames())
        assertEquals(2, oneCrlLayout.generationNames().size)
    }

    @Test
    fun `a restart serves the stored OneCRL generation with its evidence, its skipped count logged again`() {
        oneCrl.records = listOf(listed("o1", byteArrayOf(0x01)), """{"id":"neither","last_modified":$ts}""")
        syncBoth(server()).assert(SyncOutcome.INSTALLED)
        val restarted =
            SnapshotRef(
                GenerationSnapshot(
                    0,
                    mapOf(Dataset.ONECRL to DatasetGeneration(null, null, false, null, null, true, false)),
                ),
            )
        val sync =
            OneCrlDatasetSync(
                client(Server().fetcher, sources).forDataset(Dataset.ONECRL),
                oneCrlLayout,
                restarted,
                logger,
            )
        assertEquals(0, sync.recover(ts + 2 * hour))
        val served = restarted.snapshot.datasets.getValue(Dataset.ONECRL)
        assertEquals("$ts", served.generationId)
        assertEquals(ts + hour, served.sourceTimestampMillis, "the live generation ages from its last verified poll")
        val set = assertIs<OneCrlSet>(served.pathEvidence)
        assertEquals(listOf<String?>("o1"), set.hits(listOf(cert(byteArrayOf(0x01))), 0))
        assertEquals(2, warnings().size)
    }

    @Test
    fun `data-path (oc6) Firefox's bundled list re-signed and installed, each record hits the certificate built`() {
        // Firefox's services/settings/dumps/security-state/onecrl.json at cac25a6 (corpus/onecrl, MPL-2.0, test data).
        val dir = checkNotNull(System.getProperty("revokt.onecrlCorpus")) { "revokt.onecrlCorpus not set" }
        val dump = Json.parse(File(dir, "onecrl-cac25a6.json").readBytes()) as JsonObject
        val records = (dump["data"] as JsonArray).items.map { it as JsonObject }
        assertEquals(1_918, records.size)
        oneCrl.ts = checkNotNull((dump["timestamp"] as JsonInteger).toLongOrNull())
        oneCrl.records = records.map { CanonicalJson.write(it).decodeToString() }
        syncBoth(server()).assert(SyncOutcome.INSTALLED)
        assertEquals("${oneCrl.ts}", generation(Dataset.ONECRL).generationId)
        val set = evidence()
        assertEquals(1_918, set.size, "every record gives an entry")
        assertTrue(warnings().isEmpty())
        // The records each (issuer, serial) pair lists: a changed serial can be another record's, listed under the same issuer.
        val listed =
            records.groupBy(
                { (it["issuerName"] as? JsonString)?.value to (it["serialNumber"] as? JsonString)?.value },
                { (it["id"] as JsonString).value },
            )

        fun listing(
            issuer: ByteArray,
            serial: ByteArray,
        ): List<String> =
            listed[
                Base64.getEncoder().encodeToString(issuer) to
                    Base64.getEncoder().encodeToString(serial),
            ].orEmpty().sorted()
        var bySerial = 0
        var byKey = 0
        for ((i, record) in records.withIndex()) {
            val id = (record["id"] as JsonString).value

            fun member(key: String): ByteArray? =
                (record[key] as? JsonString)?.value?.let { Base64.getDecoder().decode(it) }
            val issuerName = member("issuerName")
            val serialNumber = member("serialNumber")
            if (issuerName != null && serialNumber != null) {
                bySerial++

                // A certificate with that issuer TLV and serial content: hit; one byte of either changed: not this record,
                // only one that lists the changed bytes.
                fun built(
                    issuer: ByteArray,
                    serial: ByteArray,
                ): Cert =
                    WalkerCerts.cert(TestCert(serial = TestDer.tlv(0x02, serial), issuer = issuer, spki = key.spki).der)
                assertEquals(listing(issuerName, serialNumber), set.hits(built(issuerName, serialNumber)).sorted(), id)
                for ((issuer, serial) in listOf(
                    flipped(issuerName, i) to serialNumber,
                    issuerName to flipped(serialNumber, i),
                )) {
                    val hits = set.hits(built(issuer, serial))
                    assertTrue(id !in hits, id)
                    assertEquals(listing(issuer, serial), hits.sorted(), id)
                }
            } else {
                byKey++
                // No SPKI can be built from its SHA-256: the lookup is asked with the hash a matching SPKI has.
                val subject = assertNotNull(member("subject")).toByteString()
                val hash = assertNotNull(member("pubKeyHash")).toByteString()
                val any = ByteString.EMPTY
                assertEquals(listOf(id), set.hits(any, any, subject, hash), id)
                assertEquals(
                    emptyList(),
                    set.hits(any, any, flipped(subject.toByteArray(), i).toByteString(), hash),
                    id,
                )
                assertEquals(
                    emptyList(),
                    set.hits(any, any, subject, flipped(hash.toByteArray(), i).toByteString()),
                    id,
                )
                // A certificate with that subject and any other key: no hit.
                val other = WalkerCerts.cert(TestCert(subject = subject.toByteArray(), spki = key.spki).der)
                assertEquals(emptyList(), set.hits(other), id)
            }
        }
        assertEquals(1_909 to 9, bySerial to byKey)
    }

    /** [bytes] with one byte of its last 8 changed, so a Name TLV keeps parsing (a string byte) and a hash stays 32 bytes. */
    private fun flipped(
        bytes: ByteArray,
        seed: Int,
    ): ByteArray {
        val copy = bytes.copyOf()
        val at = copy.size - 1 - seed % minOf(copy.size, 8)
        copy[at] = (copy[at].toInt() xor 0x01).toByte()
        return copy
    }

    @Test
    fun `data-path (oc2) a tombstone with no string id in a whole collection is SCHEMA_REJECTED`() {
        // The tombstone is left out of the signed payload (§7.1) but stops the merge, so the whole collection is
        // verified as served and the record reaches the schema: SCHEMA_REJECTED, the live generation kept.
        val server = server()
        val sync = source(server)
        sync.syncOnce(ts + hour).assert(SyncOutcome.INSTALLED)
        val before = oneCrlState()
        oneCrl.ts = ts + hour
        oneCrl.serve(server)
        oneCrl.records = oneCrl.records + listed("o2", byteArrayOf(0x02), at = ts + hour) +
            """{"deleted":true,"last_modified":${ts + hour}}"""
        val run = sync.syncOnce(ts + 2 * hour)
        assertEquals(
            listOf(SyncOutcome.FAILED, SyncStopReason.SCHEMA_REJECTED, Dataset.ONECRL, emptySet<Dataset>()),
            run.result.summary(),
        )
        assertEquals(before, oneCrlState())
        assertEquals("$ts", generation(Dataset.ONECRL).generationId)
        assertEquals(1, entry(oneCrlLayout).consecutiveFailures)
    }

    @Test
    fun `data-path (oc2) signature and x5u failures leave an installed OneCRL generation untouched`() {
        val server = server()
        val sync = source(server)
        sync.syncOnce(ts + hour).assert(SyncOutcome.INSTALLED)
        val before = oneCrlState()
        val records = oneCrl.records + listed("o2", byteArrayOf(0x02), at = ts + hour)
        val failures =
            listOf(
                SyncStopReason.SIGNATURE_INVALID to x5u,
                SyncStopReason.X5U_FETCH to "https://content-signature-2.cdn.mozilla.net/chains/absent.chain",
            )
        for ((n, failure) in failures.withIndex()) {
            val (code, chain) = failure
            oneCrl.ts = ts + hour
            oneCrl.serve(server)
            oneCrl.answer = {
                ok(
                    """{"changes":[${records.joinToString(",")}],"timestamp":${ts + hour},"metadata":""" +
                        """{"signatures":[{"x5u":"$chain","signature":"${"A".repeat(128)}","mode":"p384ecdsa"}]}}""",
                )
            }
            val run = sync.syncOnce(ts + (2 + n) * hour)
            assertEquals(listOf(SyncOutcome.FAILED, code, Dataset.ONECRL), run.result.summary().take(3), "$code")
            assertEquals(before, oneCrlState(), "$code")
            assertEquals(n + 1, entry(oneCrlLayout).consecutiveFailures, "$code")
        }
        assertEquals(listOf<String?>("o1"), evidence().hits(listOf(cert(byteArrayOf(0x01))), 0))
        assertEquals(emptyList(), evidence().hits(listOf(cert(byteArrayOf(0x02))), 0))
    }

    @Test
    fun `a flip that fails after the publish is repaired by the next sync's re-flip`() {
        val server = server()
        val sync = source(server)
        sync.syncOnce(ts + hour).assert(SyncOutcome.INSTALLED)
        val first = assertIs<StoreRead.Found<dev.revokt.engine.store.Pointer>>(oneCrlLayout.pointer()).value.live
        oneCrl.ts = ts + hour
        oneCrl.serve(server)
        oneCrl.records = oneCrl.records + listed("o2", byteArrayOf(0x02), at = ts + hour)
        storage.failWrite = { if (it == "onecrl/all/current") java.io.IOException("flip") else null }
        val failed = sync.syncOnce(ts + 2 * hour)
        assertEquals(
            listOf(SyncOutcome.FAILED, SyncStopReason.STORE_FAILED, Dataset.ONECRL),
            failed.result.summary().take(3),
        )
        // Published, so served, but the pointer and updater.json still name the first generation.
        assertEquals("${ts + hour}", generation(Dataset.ONECRL).generationId)
        val evidence = evidence()
        assertEquals(listOf<String?>("o2"), evidence.hits(listOf(cert(byteArrayOf(0x02))), 0))
        assertEquals(first, (oneCrlLayout.pointer() as StoreRead.Found).value.live)
        assertEquals(ts, record(oneCrlLayout).watermarkMillis)
        assertEquals(ts, entry(oneCrlLayout).lastVerifiedLastModified)
        storage.failWrite = { null }
        val repaired = sync.syncOnce(ts + 3 * hour)
        repaired.assert(SyncOutcome.UNCHANGED)
        val served = assertNotNull(generation(Dataset.ONECRL).generationFile)
        assertEquals(
            dev.revokt.engine.store
                .Pointer(served, first),
            (oneCrlLayout.pointer() as StoreRead.Found).value,
        )
        assertEquals(ts + hour, record(oneCrlLayout).watermarkMillis)
        assertEquals(ts + hour, entry(oneCrlLayout).lastVerifiedLastModified)
        assertEquals(ts + 3 * hour, record(oneCrlLayout).datasetVerifiedPollAtMillis)
        assertEquals(ts + 3 * hour, generation(Dataset.ONECRL).sourceTimestampMillis)
        assertTrue(evidence === evidence(), "the re-flip republishes the served generation's evidence")
        assertEquals(setOf(served, first), oneCrlLayout.generationNames())
    }

    @Test
    fun `an updater json write that fails after the flip is repaired by the next sync`() {
        val server = server()
        val sync = source(server)
        sync.syncOnce(ts + hour).assert(SyncOutcome.INSTALLED)
        val first = (oneCrlLayout.pointer() as StoreRead.Found).value.live
        oneCrl.ts = ts + hour
        oneCrl.serve(server)
        oneCrl.records = oneCrl.records + listed("o2", byteArrayOf(0x02), at = ts + hour)
        storage.failWrite = { if (it == "onecrl/all/updater.json") java.io.IOException("updater") else null }
        val failed = sync.syncOnce(ts + 2 * hour)
        assertEquals(
            listOf(SyncOutcome.FAILED, SyncStopReason.STORE_FAILED, Dataset.ONECRL),
            failed.result.summary().take(3),
        )
        val served = assertNotNull(generation(Dataset.ONECRL).generationFile)
        assertEquals(
            dev.revokt.engine.store
                .Pointer(served, first),
            (oneCrlLayout.pointer() as StoreRead.Found).value,
        )
        assertEquals(ts, record(oneCrlLayout).watermarkMillis, "updater.json is the first install's")
        storage.failWrite = { null }
        sync.syncOnce(ts + 3 * hour).assert(SyncOutcome.UNCHANGED)
        assertEquals(
            dev.revokt.engine.store
                .Pointer(served, first),
            (oneCrlLayout.pointer() as StoreRead.Found).value,
        )
        assertEquals(ts + hour, record(oneCrlLayout).watermarkMillis)
        assertEquals(ts + hour, entry(oneCrlLayout).lastVerifiedLastModified)
        assertEquals(ts + 3 * hour, record(oneCrlLayout).datasetVerifiedPollAtMillis)
        assertEquals(listOf<String?>("o2"), evidence().hits(listOf(cert(byteArrayOf(0x02))), 0))
    }

    @Test
    fun `a watermark above the served generation refuses a changeset between them after a fall back to previous`() {
        syncBoth(server()).assert(SyncOutcome.INSTALLED)
        oneCrl.ts = ts + 2 * hour
        oneCrl.records = oneCrl.records + listed("o3", byteArrayOf(0x03), at = ts + 2 * hour)
        syncBoth(server(), now = ts + 3 * hour).assert(SyncOutcome.INSTALLED)
        val pointer = (oneCrlLayout.pointer() as StoreRead.Found).value
        // The live file rots: a restart serves previous, at ts, beside a watermark of ts + 2 h.
        storage.write(oneCrlLayout.generationKey(pointer.live), "{}".encodeToByteArray())
        snapshot.publish(
            GenerationSnapshot(
                snapshot.snapshot.generationEpoch + 1,
                snapshot.snapshot.datasets +
                    (Dataset.ONECRL to DatasetGeneration(null, null, false, null, null, true, false)),
            ),
        )
        oneCrl.ts = ts + hour
        oneCrl.records = listOf(listed("o1", byteArrayOf(0x01)), listed("o2", byteArrayOf(0x02), at = ts + hour))
        val run = syncBoth(server(), now = ts + 4 * hour)
        assertEquals(
            listOf(SyncOutcome.SKIPPED, SyncStopReason.ROLLBACK_REFUSED, Dataset.ONECRL),
            run.result.summary().take(3),
        )
        assertEquals("$ts", generation(Dataset.ONECRL).generationId, "previous, served")
        assertEquals(pointer.previous, generation(Dataset.ONECRL).generationFile)
        assertEquals(ts + 2 * hour, record(oneCrlLayout).watermarkMillis)
        assertEquals(pointer, (oneCrlLayout.pointer() as StoreRead.Found).value)
        assertEquals(emptyList(), evidence().hits(listOf(cert(byteArrayOf(0x02))), 0))
        assertEquals(emptyList(), evidence().hits(listOf(cert(byteArrayOf(0x03))), 0))
    }

    @Test
    fun `the OneCRL handler syncs ONECRL only`() {
        val crlite = client(Server().fetcher, sources)
        assertFailsWith<IllegalArgumentException> {
            OneCrlDatasetSync(crlite.forDataset(Dataset.INTERMEDIATES), preloadStore, snapshot, logger)
        }
        assertEquals("onecrl/all", OneCrlDatasetSync.of(crlite, storage, snapshot, logger).store.root)
    }

    private fun ByteArray.sha(): ByteArray =
        okio.ByteString
            .of(*this)
            .sha256()
            .toByteArray()
}
