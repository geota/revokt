// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.seed

import dev.revokt.ClubcardCorpus
import dev.revokt.CrliteChannel
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.RevoktLimits
import dev.revokt.engine.ct.CtLogFixtures
import dev.revokt.engine.fetch.ScriptedFetcher
import dev.revokt.engine.fetch.json
import dev.revokt.engine.fetch.ok
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.update.UpdateFixtures
import dev.revokt.engine.verify.ContentSignature
import dev.revokt.verify.JcaFixtures
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertIs

/**
 * Writes data/seed's `check` fixture (#145): a Remote Settings exchange signed under this suite's **test** keys (the
 * x5u chain of [dev.revokt.engine.verify.X5uChainFixture], never a real or Mozilla key), recorded from [SeedJob] over the
 * scripted server, so the data/seed build runs its write, pack and smoke-load tasks with no network. Run only to
 * regenerate it: `./gradlew :revokt-engine:jvmTest --tests '*SeedCheckFixtureWriter*' -Drevokt.writeSeedFixture=$PWD/data/seed/src/test/resources/fixture`.
 * The attachments are routed to the committed `corpus/clubcard` filters rather than copied. `monitor/changes` also lists
 * the other default collections, `onecrl` (onecrl.md §2), `intermediates` (spec §7.4) and `ct-logs` (ct-logs.md): the
 * onecrl changeset, one placeholder issuer-and-serial record, the intermediates changeset, an empty collection (no
 * attachment; its bundle is a 404), and the ct-logs changeset, one placeholder log, each at its own `<ts>`, are recorded
 * after the job, so a `Revokt` syncing the fixture's source syncs all four datasets.
 *
 * Files: `routes.tsv` (each URL the job fetched and the file that answers it, `corpus:<path>` for a corpus filter),
 * one `<n>.body` per other response, `pin.txt` (the test root's SPKI SHA-256), `now.txt` (the fetch clock) and
 * `version.txt` (the date version of `<ts>`).
 */
internal class SeedCheckFixtureWriter : SeedFixture() {
    @Test
    fun `writes data seed's check fixture when asked`() {
        val dir = System.getProperty("revokt.writeSeedFixture")?.let(::File) ?: return
        dir.mkdirs()
        dir.listFiles().orEmpty().forEach { it.delete() }
        val server = Server()
        val routes = StringBuilder("# url\tfile (written by SeedCheckFixtureWriter; test keys only)\n")
        var n = 0
        val corpus =
            mapOf(
                UpdateFixtures.FULL_PATH to ClubcardCorpus.file(UpdateFixtures.FULL_PATH).readBytes(),
                UpdateFixtures.DELTA_PATH to ClubcardCorpus.file(UpdateFixtures.DELTA_PATH).readBytes(),
            )
        val recording =
            ScriptedFetcher { request ->
                val response = server.fetcher.fetch(request)
                check(response.status == 200) { "${request.url}: ${response.status}" }
                val body = response.body
                val file =
                    corpus.entries.firstOrNull { it.value.contentEquals(body) }?.let { "corpus:${it.key}" }
                        ?: "${n++}.body".also { File(dir, it).writeBytes(body) }
                routes
                    .append(request.url)
                    .append('\t')
                    .append(file)
                    .append('\n')
                response
            }
        val oneCrlTs = ts - hour
        val oneCrlUrl = "$base/buckets/security-state/collections/onecrl/changeset?_expected=$oneCrlTs"
        val preloadTs = ts - 2 * hour
        val preloadUrl = "$base/buckets/security-state/collections/intermediates/changeset?_expected=$preloadTs"
        val ctLogsTs = ts - 3 * hour
        val ctLogsUrl = "$base/buckets/security-state/collections/ct-logs/changeset?_expected=$ctLogsTs"
        server.overrides[monitor] = {
            ok(
                """{"changes":[{"id":"x","bucket":"security-state","collection":"cert-revocations",""" +
                    """"last_modified":$ts},{"id":"y","bucket":"security-state","collection":"onecrl",""" +
                    """"last_modified":$oneCrlTs},{"id":"z","bucket":"security-state","collection":"intermediates",""" +
                    """"last_modified":$preloadTs},{"id":"w","bucket":"security-state","collection":"ct-logs",""" +
                    """"last_modified":$ctLogsTs}],"timestamp":$ts}""",
            )
        }
        val issuer = Base64.getEncoder().encodeToString(TestCert.name("Placeholder Revoked CA"))
        val oneCrl =
            """{"id":"00000000-0000-4000-8000-000000000001","issuerName":"$issuer","last_modified":$oneCrlTs,""" +
                """"serialNumber":"AQ=="}"""

        fun signed(
            records: List<String>,
            at: Long,
        ): FetchResponse {
            val payload = checkNotNull(ContentSignature.recordsJson(records.map(::json), at))
            val signature =
                Base64.getUrlEncoder().withoutPadding().encodeToString(
                    JcaFixtures.sign(
                        "SHA384withECDSAinP1363Format",
                        leafKey.private,
                        "Content-Signature:\u0000".encodeToByteArray() + payload,
                    ),
                )
            return ok(
                """{"changes":[${records.joinToString(",")}],"timestamp":$at,"metadata":{"signatures":""" +
                    """[{"x5u":"$x5u","signature":"$signature","mode":"p384ecdsa"}]}}""",
            )
        }
        server.overrides[oneCrlUrl] = { signed(listOf(oneCrl), oneCrlTs) }
        server.overrides[preloadUrl] = { signed(emptyList(), preloadTs) }
        val ctLog =
            CtLogFixtures.json(
                "00000000-0000-4000-8000-000000000002",
                CtLogFixtures.members(CtLogFixtures.spki(), "Placeholder Operator"),
                ctLogsTs,
            )
        server.overrides[ctLogsUrl] = { signed(listOf(ctLog), ctLogsTs) }
        val now = ts + hour
        assertIs<SeedJobResult.Built>(SeedJob(source, recording, verifier, CrliteChannel.COMPAT).build(now))
        for (url in listOf(oneCrlUrl, preloadUrl, ctLogsUrl)) {
            recording.fetch(
                FetchRequest
                    .Builder()
                    .url(url)
                    .maxBodyBytes(RevoktLimits.MAX_JSON_BYTES)
                    .build(),
            )
        }
        File(dir, "routes.tsv").writeText(routes.toString())
        File(dir, "pin.txt").writeText(pinned.single().hex() + "\n")
        File(dir, "now.txt").writeText("$now\n")
        File(dir, "version.txt").writeText("2026.10.21\n")
    }
}
