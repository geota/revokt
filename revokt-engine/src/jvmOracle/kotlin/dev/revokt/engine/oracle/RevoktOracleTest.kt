// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.oracle

import dev.revokt.engine.parse.oracle.Oracle3a
import dev.revokt.engine.parse.oracle.Oracle3b
import dev.revokt.engine.parse.producer.ProducerCorpus
import okio.ByteString.Companion.toByteString
import java.io.File
import java.util.Base64
import java.util.concurrent.CompletableFuture
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * #118's acceptance for the Panama binding of `native/revokt-oracle`: ABI version 1; `canonical_json` over #97's recorded
 * vectors and 3a and 3b over the replay corpus equal their recorded goldens; and on the same inputs every export answers
 * what the CLI's pipe answers (`revokt.oracleCli`, built with the library by `buildRevoktOracle`).
 */
internal class RevoktOracleTest {
    private val oracle = RevoktOracle.instance

    /** `canonical-json.tsv`'s rows: the input, and the recorded reply as the pipe wrote it. */
    private val vectors: List<Pair<ByteArray, String>> by lazy {
        val text =
            checkNotNull(javaClass.getResourceAsStream("/dev/revokt/engine/json/canonical-json.tsv")) {
                "missing canonical-json.tsv"
            }.use { it.readBytes().decodeToString() }
        text
            .lines()
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .map { line ->
                val f = line.split('\t', limit = 3)
                Base64.getDecoder().decode(f[1]) to f[2]
            }
    }

    /** The inputs `record-goldens.sh` records on this JDK: the corpus and what each platform oracle reads of it. */
    private val corpus: List<ByteArray> by lazy {
        ProducerCorpus
            .byOrigin(
                ProducerCorpus.inputs + ProducerCorpus.readInputs(),
            ) { it.der.toByteString() }
            .map { it.der }
    }

    @Test
    fun `the library is ABI version 1`() {
        assertEquals(1, oracle.abiVersion())
        assertEquals(RevoktOracle.ABI_VERSION, oracle.abiVersion())
    }

    @Test
    fun `canonical_json over the recorded vectors equals the recorded replies`() {
        assertTrue(vectors.size > 4000, "only ${vectors.size} vectors")
        for ((input, recorded) in vectors) {
            assertEquals(recorded, oracle.canonicalJsonLine(input), Base64.getEncoder().encodeToString(input))
        }
        // The body of an OK is the canonical JSON itself (what #100's differential compares).
        val reply = oracle.canonicalJson("""{"b": 1, "a": [2.5, -0]}""".encodeToByteArray())
        assertEquals(RevoktOracle.OK, reply.code)
        assertContentEquals("""{"a":[2.5E0,-0E0],"b":1}""".encodeToByteArray(), reply.body)
        assertEquals(RevoktOracle.REJECTED, oracle.canonicalJson("[1,]".encodeToByteArray()).code)
    }

    @Test
    fun `3a and 3b over the replay corpus equal the recorded goldens`() {
        val codes = HashMap<String, Int>()
        for (der in corpus) {
            val sha =
                der
                    .toByteString()
                    .sha256()
                    .hex()
            val missing = "no %s golden for $sha; run native/revokt-oracle/record-goldens.sh"
            assertEquals(Oracle3a.reply(sha) ?: fail(missing.format("3a")), oracle.x509Line(der), "3a $sha")
            assertEquals(Oracle3b.reply(sha) ?: fail(missing.format("3b")), oracle.locateLine(der), "3b $sha")
            for ((name, reply) in listOf("3a" to oracle.x509(der), "3b" to oracle.locate(der))) {
                codes.merge("$name ${reply.code}", 1, Int::plus)
            }
        }
        println("3a and 3b exports over ${corpus.size} inputs: $codes")
        assertTrue(corpus.size > 1000, "only ${corpus.size} inputs")
        // Every reply class the corpus holds is reached: 3a's OK and ERR, 3b's LOCATED, CANON and NOT_LOCATED.
        for (key in listOf("3a 0", "3a 1", "3b 0", "3b 1", "3b 2")) assertTrue(key in codes, "no $key reply: $codes")
    }

    @Test
    fun `every export answers what the CLI answers on the same inputs`() {
        val texts = vectors.map { it.first }
        assertEquals(cli("canonical-json", texts), texts.map { oracle.canonicalJsonLine(it) }, "canonical-json")
        val ders = listOf(ByteArray(0)) + corpus
        assertEquals(cli("x509", ders), ders.map { oracle.x509Line(it) }, "x509")
        assertEquals(cli("locate", ders), ders.map { oracle.locateLine(it) }, "locate")
    }

    @Test
    fun `an empty input is the pipe's empty line`() {
        assertEquals("ERR\tempty input", oracle.x509Line(ByteArray(0)))
        assertEquals("NOT_LOCATED\tempty input", oracle.locateLine(ByteArray(0)))
        assertEquals(RevoktOracle.REJECTED, oracle.canonicalJson(ByteArray(0)).code)
    }

    @Test
    fun `the library is loaded once`() {
        val path = File(checkNotNull(System.getProperty("revokt.oracleLibrary"))).toPath()
        assertTrue(RevoktOracle.load(path) === RevoktOracle.instance)
        assertTrue(RevoktOracle.load(path.parent.resolve(".").resolve(path.fileName)) === RevoktOracle.instance)
    }

    /** The CLI's reply to each of [inputs] through `revokt-oracle <command>`, one line each. */
    private fun cli(
        command: String,
        inputs: List<ByteArray>,
    ): List<String> {
        val binary = checkNotNull(System.getProperty("revokt.oracleCli")) { "revokt.oracleCli is not set" }
        val process = ProcessBuilder(binary, command).redirectError(ProcessBuilder.Redirect.INHERIT).start()
        val writer =
            CompletableFuture.runAsync {
                process.outputStream.bufferedWriter().use { w ->
                    for (input in inputs) w.write(Base64.getEncoder().encodeToString(input) + "\n")
                    w.write("##\n")
                }
            }
        val lines = process.inputStream.bufferedReader().readLines()
        writer.join()
        assertEquals(0, process.waitFor(), "revokt-oracle $command")
        assertEquals("##", lines.lastOrNull(), "revokt-oracle $command")
        return lines.dropLast(1)
    }
}
