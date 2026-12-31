// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.RevoktLimits
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.WarningCode
import dev.revokt.engine.fetch.FetchLimits
import dev.revokt.engine.fetch.json
import dev.revokt.engine.preload.PreloadSchema
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §7.4 "Records" and the §5.1 limits row of `MAX_PRELOAD_RECORDS` (data-path fixture (i)): the intermediates
 * schema reads `id`, `derHash` and `attachment.{hash,size,location}` only, and a changeset holds at most the
 * configured `MAX_PRELOAD_RECORDS` records, `MAX_CHANGESET_RECORDS` not applying.
 */
internal class PreloadSchemaTest : PreloadFixture() {
    private val hash = "ab".repeat(32)

    private fun record(
        attachment: String = """{"hash":"$hash","size":10,"location":"a/b.pem"}""",
        extra: String = "",
    ): String = """{"id":"r1","derHash":"x",$extra"attachment":$attachment}"""

    private fun check(vararg records: String): PreloadSchema.Check =
        PreloadSchema.check(records.map(::json), RevoktLimits.MAX_PRELOAD_RECORDS)

    /** `INSTALLED`, with the record count's `CAP_NEAR_LIMIT` warning among only such warnings (§4). */
    private fun SyncRun.assertNearCap() {
        assertEquals(SyncOutcome.INSTALLED to null, result.outcome to result.stopReason, "$result")
        val warnings = result.warnings
        assertTrue(warnings.all { it.code == WarningCode.CAP_NEAR_LIMIT }, "$warnings")
        assertTrue(
            warnings.any { "records, above half of ${RevoktLimits.MAX_PRELOAD_RECORDS}" in it.message },
            "$warnings",
        )
    }

    @Test
    fun `data-path (i, part) records with just id, derHash and attachment or with older members pass`() {
        val minimal = assertIs<PreloadSchema.Check.Passed>(check(record())).records.single()
        assertEquals(
            listOf("r1", hash, "10", "a/b.pem"),
            listOf(minimal.id, minimal.sha256.hex(), "${minimal.size}", minimal.location),
        )
        val older =
            record(
                extra =
                    """"subject":"CN=Placeholder","subjectDN":"MA==","pubKeyHash":"AA==","crlite_enrolled":false,""" +
                        """"whitelist":false,"last_modified":1,""",
            )
        assertIs<PreloadSchema.Check.Passed>(check(older))
        // attachment.filename and mimetype are not read: absent, or of any type.
        assertIs<PreloadSchema.Check.Passed>(
            check(record("""{"hash":"$hash","size":10,"location":"a","filename":7,"mimetype":null}""")),
        )
        // location is a string, any string.
        assertIs<PreloadSchema.Check.Passed>(check(record("""{"hash":"$hash","size":0,"location":""}""")))
    }

    @Test
    fun `each field outside the schema rejects the record at its index`() {
        val bad =
            listOf(
                """{"derHash":"x","attachment":{"hash":"$hash","size":1,"location":"a"}}""",
                """{"id":7,"derHash":"x","attachment":{"hash":"$hash","size":1,"location":"a"}}""",
                """{"id":"r","attachment":{"hash":"$hash","size":1,"location":"a"}}""",
                """{"id":"r","derHash":null,"attachment":{"hash":"$hash","size":1,"location":"a"}}""",
                """{"id":"r","derHash":"x"}""",
                """{"id":"r","derHash":"x","attachment":"a"}""",
                record("""{"size":1,"location":"a"}"""),
                record("""{"hash":"${hash.uppercase()}","size":1,"location":"a"}"""),
                record("""{"hash":"${hash.dropLast(1)}","size":1,"location":"a"}"""),
                record("""{"hash":"$hash","size":-1,"location":"a"}"""),
                record("""{"hash":"$hash","size":1.0,"location":"a"}"""),
                record("""{"hash":"$hash","size":"1","location":"a"}"""),
                record("""{"hash":"$hash","size":1}"""),
                record("""{"hash":"$hash","size":1,"location":3}"""),
            )
        for (b in bad) {
            val rejected = assertIs<PreloadSchema.Check.Rejected>(check(record(), b), b)
            assertEquals(1, rejected.index, b)
        }
    }

    @Test
    fun `a CRLite and a OneCRL record fail the schema`() {
        assertIs<PreloadSchema.Check.Rejected>(check(full.json()))
        assertIs<PreloadSchema.Check.Rejected>(
            check("""{"id":"o1","issuerName":"MA==","serialNumber":"AQ==","last_modified":1}"""),
        )
    }

    @Test
    fun `more records than the cap is rejected with no index, and the cap itself passes`() {
        val records = List(4) { json(record()) }
        assertNull(assertIs<PreloadSchema.Check.Rejected>(PreloadSchema.check(records, 3)).index)
        assertEquals(4, assertIs<PreloadSchema.Check.Passed>(PreloadSchema.check(records, 4)).records.size)
    }

    @Test
    fun `data-path (i) 8,193 records is TOO_MANY_RECORDS before any body is fetched`() {
        pres = (1..RevoktLimits.MAX_PRELOAD_RECORDS + 1).map { pre(it) }
        val server = preloadServer()
        // The changeset of 8,193 placeholder records is above half of MAX_JSON_BYTES.
        preloadSync(server).assert(SyncStopReason.TOO_MANY_RECORDS, WarningCode.CAP_NEAR_LIMIT)
        assertEquals(emptyList(), server.attachmentRequests())
        assertNull(preloadLive())
    }

    @Test
    fun `data-path (i) 8,192 records install, over MAX_CHANGESET_RECORDS`() {
        pres = (1..RevoktLimits.MAX_PRELOAD_RECORDS).map { pre(it) }
        bundle = bundleOf()
        preloadSync(preloadServer()).assertNearCap()
        assertEquals(RevoktLimits.MAX_PRELOAD_RECORDS, preloadSet().certificates.size)
    }

    @Test
    fun `a raised maxPreloadRecords admits one more record, in the sync and in Load's step 2`() {
        val raised = RevoktLimits.MAX_PRELOAD_RECORDS + 1
        pres = (1..raised).map { pre(it) }
        bundle = bundleOf()
        val store = IntermediatesDatasetSync.layout(storage, RevoktLimits.MAX_JSON_BYTES, raised)
        preloadSync(preloadServer(), limits = FetchLimits(maxPreloadRecords = raised), store = store).assertNearCap()
        assertEquals(raised, preloadSet().certificates.size)
        // The default cap's Load step 2 refuses that generation.
        val name = checkNotNull(preloadLive())
        assertEquals(dev.revokt.engine.store.StoreRead.Malformed, intermediates.stored(name))
        assertEquals(Dataset.INTERMEDIATES, store.dataset)
    }

    @Test
    fun `maxPreloadRecords below MAX_PRELOAD_RECORDS throws`() {
        assertFailsWith<IllegalArgumentException> {
            FetchLimits(maxPreloadRecords = RevoktLimits.MAX_PRELOAD_RECORDS - 1)
        }
    }
}
