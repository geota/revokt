// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.oracle

import dev.revokt.engine.parse.producer.ExternalCorpus
import dev.revokt.engine.parse.producer.ProducerCorpus
import java.io.File
import java.security.DigestOutputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.zip.GZIPOutputStream
import kotlin.test.Test

/**
 * Writes the large corpus's device bundle (#472) when `revokt.writeDeviceLargeBundle` names a directory: the build's
 * `deviceLargeBundle` task runs it under `-Prevokt.corpus`, and the nightly android job pushes the directory to
 * `/data/local/tmp/revokt-large` on the emulator, where revokt-android's `LargeCorpusReplayTest` streams it through the
 * shell (an app cannot read `/data/local/tmp` itself). It is too large for the test APK.
 *
 * - `inputs/<0-f>.tsv.gz`: the large corpus's inputs ([AndroidImages.largeInputs]) whose SHA-256 starts with that digit,
 *   `<name> TAB <base64 DER>` per line in corpus order: the shards of the recording the device writes.
 * - `inputs.tsv`: `<digit> TAB <lines> TAB <SHA-256 of the shard's uncompressed bytes>` per shard, so the device fails
 *   on a shard it did not read whole.
 * - `recordings/<key>/<0-f>.tsv.gz`: each image's large-corpus recording in the pinned corpus (`replay/android/<key>/`),
 *   copied as they are, which the device compares its view with. An image with none has no directory.
 */
class DeviceLargeBundleWriterTest {
    @Test
    fun `the large corpus's device bundle is written when requested`() {
        val path = System.getProperty("revokt.writeDeviceLargeBundle") ?: return
        checkNotNull(ExternalCorpus.dir) { "the large corpus's device bundle needs -Prevokt.corpus" }
        val inputs = AndroidImages.largeInputs
        check(inputs.isNotEmpty()) { "no large-corpus inputs in ${ExternalCorpus.dir}" }
        val dir = File(path)
        dir.deleteRecursively()
        File(dir, "inputs").mkdirs()
        val byShard = inputs.groupBy { PlatformRecording.shard(PlatformReplay.sha(it.der)) }
        val index = StringBuilder()
        for (digit in 0 until PlatformRecording.SHARDS) {
            val shard = byShard[digit].orEmpty()
            val sha = writeShard(File(dir, "inputs/%x.tsv.gz".format(digit)), shard)
            index.append("%x\t%d\t%s\n".format(digit, shard.size, sha))
        }
        File(dir, "inputs.tsv").writeText(index.toString())
        val recordings = ExternalCorpus.replay(AndroidImages.LARGE_DIR)?.takeIf { it.isDirectory }
        for ((key, _) in AndroidImages.large) {
            checkNotNull(recordings).resolve(key).copyRecursively(File(dir, "recordings/$key"))
        }
        println(
            "large device bundle: ${inputs.size} inputs, recordings for ${AndroidImages.large.keys.ifEmpty {
                listOf("no image")
            }} in $dir",
        )
    }

    /** Writes [inputs] to [file] gzipped, `<name> TAB <base64 DER>` per line, and returns the SHA-256 of the lines. */
    private fun writeShard(
        file: File,
        inputs: List<ProducerCorpus.Input>,
    ): String {
        val sha = MessageDigest.getInstance("SHA-256")
        DigestOutputStream(GZIPOutputStream(file.outputStream()), sha).bufferedWriter().use { w ->
            for (input in inputs) {
                require(input.name.none { it == '\t' || it == '\n' }) { "${input.name}: a tab or a newline" }
                w
                    .append(input.name)
                    .append('\t')
                    .append(Base64.getEncoder().encodeToString(input.der))
                    .append('\n')
            }
        }
        return JavaFields.hex(sha.digest())
    }
}
