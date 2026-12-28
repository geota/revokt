// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 cannot read the 2.4 stdlib's metadata and reports the code after a call returning Nothing as unreachable
// (as in revokt-engine's SeedJob); kotlinc's own check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.denylist

import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.system.exitProcess

/**
 * The denylist job's entry (`writeDenylist`): `--version YYYY.MM.DD --out <dir>
 * --licence-pins <name=hex,...> --history <file> [--previous <jar>] [--allow-removal <hex,...>]`. Reads its inputs
 * over HTTPS ([HttpsFetch]), builds and checks the file ([DenylistJob]), and only then writes the outputs. Exit 0 when
 * written, 1 when the job failed (nothing written), 2 on a usage error.
 */
fun main(args: Array<String>) {
    val parsed = DenylistArgs.parse(args) ?: usage()
    val pins = DenylistArgs.pins(parsed.getValue("--licence-pins")) ?: usage()
    exitProcess(run(DenylistJob(HttpsFetch(), pins, history(parsed), STDERR), parsed))
}

/** Reads `--history`, `distrust-history.json`; one that cannot be read fails the dates, not the denylist ([Distrust]). */
internal fun history(args: Map<String, String>): () -> ByteArray =
    {
        val file = args.getValue("--history")
        try {
            Files.readAllBytes(Path.of(file))
        } catch (e: IOException) {
            fail("the distrust history $file cannot be read: ${e::class.java.name}", e)
        }
    }

/** Runs [job] with [args] and reports on stderr: 0 when the outputs are written, 1 otherwise. */
internal fun run(
    job: DenylistJob,
    args: Map<String, String>,
): Int {
    val out = Path.of(args.getValue("--out"))
    DenylistJob.clear(out)
    return try {
        val previous = args["--previous"]?.let { PreviousRelease.of(Path.of(it)) }
        val allow =
            args["--allow-removal"]?.let { list ->
                list.split(',').toSet().also { hashes ->
                    if (hashes.any { !isLowerHex(it, 64) }) fail("--allow-removal is not 64-hex hashes")
                }
            }
        val output = job.build(args.getValue("--version"), previous, allow)
        DenylistJob.write(out, output)
        STDERR(
            "wrote $out: ${output.entries.size} entries, ${output.distrust.entries} dates, publish=${output.publish}",
        )
        0
    } catch (e: DenylistJobException) {
        STDERR("nothing written: ${e.message}")
        1
    }
}

/** The time a whole response body may take: the largest input, the 16 MiB `.crate`, in well under a minute. */
internal val READ_DEADLINE: Duration = Duration.ofMinutes(5)

internal val STDERR: (String) -> Unit = { System.err.println("denylist: $it") }

/**
 * The entries' arguments: `--name value` pairs, each of [required] once, `--previous` and `--allow-removal` at most
 * once, nothing else.
 */
internal object DenylistArgs {
    /** `--licence-pins chromium=<hex>,rustls-webpki=<hex>,nss=<hex>` as name to SHA-256, or null when it is not exactly that. */
    fun pins(value: String): Map<String, String>? {
        val pins = value.split(',').map { it.substringBefore('=', "") to it.substringAfter('=', "") }
        val names = setOf(DenylistJob.CHROMIUM, Webpki.NAME, Nss.NAME)
        return pins.toMap().takeIf { m ->
            pins.size == names.size && m.keys == names &&
                m.values.all { isLowerHex(it, 64) }
        }
    }

    private val OPTIONAL = setOf("--previous", "--allow-removal")

    fun parse(
        args: Array<String>,
        required: Set<String> = setOf("--version", "--out", "--licence-pins", "--history"),
    ): Map<String, String>? {
        if (args.size % 2 != 0) return null
        val out = LinkedHashMap<String, String>()
        for (i in args.indices step 2) {
            val name = args[i]
            if ((name !in required && name !in OPTIONAL) || name in out) return null
            out[name] = args[i + 1]
        }
        return out.takeIf { it.keys.containsAll(required) }
    }
}

/**
 * GETs over HTTPS with the JDK's client: no redirect followed, a 200 or nothing, a body over its cap refused rather
 * than truncated, and the whole body read within [READ_DEADLINE] (the request timeout bounds only the headers), so a
 * server that stalls fails the run instead of holding it. HTTPS authenticates the responses as Gitiles' and crates.io's;
 * the job then checks what it read (the `.crate` against the index checksum, webpki's files against their pins, both
 * lists against their grammar), and the attestation binds the file, and the inputs it names, to the run.
 */
internal class HttpsFetch(
    private val readDeadline: Duration = READ_DEADLINE,
    private val client: HttpClient =
        HttpClient
            .newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(30))
            .build(),
) : Fetch {
    override fun get(
        url: String,
        maxBytes: Int,
    ): ByteArray {
        if (!url.startsWith("https://")) fail("not an https URL: $url")
        val request =
            HttpRequest
                .newBuilder(URI.create(url))
                .timeout(Duration.ofMinutes(2))
                .header("User-Agent", "revokt-denylist-job")
                .GET()
                .build()
        val response =
            try {
                client.send(request, HttpResponse.BodyHandlers.ofInputStream())
            } catch (e: IOException) {
                fail("GET $url failed: ${e::class.java.name}", e)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                fail("GET $url was interrupted", e)
            }
        response.body().use { body ->
            if (response.statusCode() != 200) fail("GET $url answered ${response.statusCode()}")
            return readWithin(body, maxBytes, readDeadline, "GET $url")
        }
    }
}

/**
 * [body] read to at most [maxBytes] + 1 bytes within [deadline], or the job fails naming [what]: a body over the cap is
 * refused, and one not read in time is closed, which ends the blocked read.
 */
internal fun readWithin(
    body: InputStream,
    maxBytes: Int,
    deadline: Duration,
    what: String,
): ByteArray {
    val read = CompletableFuture.supplyAsync { body.readNBytes(maxBytes + 1) }
    val bytes =
        try {
            read.get(deadline.toMillis(), TimeUnit.MILLISECONDS)
        } catch (e: TimeoutException) {
            body.close()
            fail("$what did not finish within $deadline", e)
        } catch (e: ExecutionException) {
            fail("$what failed while reading: ${(e.cause ?: e)::class.java.name}", e)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            fail("$what was interrupted", e)
        }
    if (bytes.size > maxBytes) fail("$what is over $maxBytes bytes")
    return bytes
}

private fun usage(): Nothing {
    System.err.println(
        "usage: --version YYYY.MM.DD --out <dir> --licence-pins chromium=<hex>,rustls-webpki=<hex>,nss=<hex> --history <file> [--previous <jar>] [--allow-removal <hex,...>]",
    )
    exitProcess(2)
}
