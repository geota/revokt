// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import kotlin.system.exitProcess

/**
 * The check path's job (`writeTestDenylist`): `--corpus <corpus/denylist> --version YYYY.MM.DD --out <dir>
 * --licence-pins <name=hex,...> [--previous <jar>]`. The same [DenylistJob] and [run] as `writeDenylist`, over [RecordedInputs] instead of the network.
 */
fun main(args: Array<String>) {
    val parsed =
        DenylistArgs.parse(args, setOf("--corpus", "--version", "--out", "--licence-pins"))
            ?: exitProcess(2)
    val pins = DenylistArgs.pins(parsed.getValue("--licence-pins")) ?: exitProcess(2)
    val inputs = RecordedInputs(Path.of(parsed.getValue("--corpus")))
    val status = run(DenylistJob(inputs, pins, { inputs.history }, STDERR), parsed)
    if (status == 0 && inputs.unanswered.isNotEmpty()) {
        System.err.println("denylist: the job asked for URLs the recorded inputs do not hold: ${inputs.unanswered}")
        exitProcess(1)
    }
    exitProcess(status)
}

/**
 * The inputs fixture (dl3) records (test-plan.md, references.md "M2: OneCRL, the denylist and the path layer"): Chromium's
 * `.inc` and `LICENSE` at [COMMIT] rustls-webpki [VERSION]'s `.crate`, and NSS's `certdata.txt` and `COPYING` at
 * [NSS_COMMIT], kept byte for byte in [corpus] beside the history that went with them ([history]), served as Gitiles, crates.io and GitHub serve them. Gitiles' `main`, NSS's
 * refs and the sparse index are ours: the fields the job reads, with the
 * index's real checksums for the release, the release before it and the pre-release after it. Any other URL is a 404,
 * recorded in [unanswered]. [overrides] replaces a URL's body, for tests.
 */
class RecordedInputs(
    private val corpus: Path,
    private val overrides: Map<String, ByteArray> = emptyMap(),
) : Fetch {
    val unanswered: MutableList<String> = mutableListOf()

    /** `data/denylist/distrust-history.json` as it was for NSS at [NSS_COMMIT]: a later one may name roots that commit holds. */
    val history: ByteArray get() = Files.readAllBytes(corpus.resolve("nss-b6ab982f/distrust-history.json"))

    private fun base64(path: String) = Base64.getEncoder().encode(Files.readAllBytes(corpus.resolve(path)))

    private fun body(url: String): ByteArray? =
        when (url) {
            Chromium.MAIN_URL -> ")]}'\n{\n  \"commit\": \"$COMMIT\",\n  \"tree\": \"$TREE\"\n}\n".encodeToByteArray()
            Chromium.fileUrl(COMMIT, Chromium.INC) -> base64("chromium-87c0b533/cert_verify_proc_blocklist.inc")
            Chromium.fileUrl(COMMIT, Chromium.LICENSE) -> base64("chromium-87c0b533/LICENSE")
            Webpki.INDEX_URL -> INDEX.encodeToByteArray()
            Webpki.crateUrl(VERSION) -> Files.readAllBytes(corpus.resolve("rustls-webpki-$VERSION.crate"))
            Nss.REFS_URL -> refs(NSS_COMMIT)
            Nss.fileUrl(NSS_COMMIT, Nss.CERTDATA) -> Files.readAllBytes(corpus.resolve("nss-b6ab982f/certdata.txt"))
            Nss.fileUrl(NSS_COMMIT, Nss.COPYING) -> Files.readAllBytes(corpus.resolve("nss-b6ab982f/COPYING"))
            else -> null
        }

    override fun get(
        url: String,
        maxBytes: Int,
    ): ByteArray {
        val bytes =
            overrides[url] ?: body(url) ?: run {
                unanswered += url
                fail("GET $url answered 404")
            }
        if (bytes.size > maxBytes) fail("GET $url is over $maxBytes bytes")
        return bytes
    }

    companion object {
        const val COMMIT = "87c0b533add1213dd5b7bbc6f2f3b1132941c1db"
        const val TREE = "0000000000000000000000000000000000000000"
        const val VERSION = "0.103.17"
        const val CKSUM = "e3a0760a887c14823fca5a1c970b01d47c328c696c0c64829d1df50e8f853fd5"

        /** The licence pins of the recorded inputs, which the build's (DataArtifacts.DENYLIST_LICENCE_PINS) equal. */
        val PINS: Map<String, String> =
            mapOf(
                "chromium" to "368cca1106be99d39ecd32a38d8305585d802a475effb66380b91ffc9bcf709b",
                "rustls-webpki" to "5b698ca13897be3afdb7174256fa1574f8c6892b8bea1a66dd6469d3fe27885a",
                "nss" to "a20c1a32d1f8102432360b42e932869f7c11c7cdbacf9cac554c422132af47f4",
            )
        const val NSS_COMMIT = "b6ab982fbe6e7c7716317371648bab5045c5e0ec"
        const val CERTDATA_SHA256 = "7feb7e5999cbe4a2d528ecfcc851f4e21f39ed86ea3f93bc1b0c149093944b3a"

        /** What git's advertisement says of `master`, with a branch and a tag beside it. */
        fun refs(commit: String): ByteArray =
            (
                "001e# service=git-upload-pack\n0000015b$commit HEAD\u0000multi_ack agent=git/x\n" +
                    "004b$TREE refs/heads/master-2\n003f$commit refs/heads/master\n003e$TREE refs/tags/x\n0000"
            ).encodeToByteArray()

        const val INC_SHA256 = "e8f7f45ee96c940f41ec889f22072ca00c96877edf7ad38a331bf7fa23df9333"

        /** The sparse index's lines for 0.103.16, 0.103.17 and 0.104.0-alpha.9, trimmed to the members the job reads. */
        val INDEX: String =
            listOf(
                "0.103.16" to "4443b1b6d39d7c663139942cc4558262562d2c84123bb6282ef177009ca8b281",
                VERSION to CKSUM,
                "0.104.0-alpha.9" to "8180a98d9218fd7c5164f44184e58de0c77b1843e4393a6ffc537d1a08d49b7c",
            ).joinToString("") { (v, c) ->
                """{"name":"rustls-webpki","vers":"$v","deps":[],"cksum":"$c","features":{},"yanked":false}""" +
                    "\n"
            }
    }
}
