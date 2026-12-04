// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.oracle

import java.io.File
import java.util.Base64
import kotlin.test.Test

/**
 * Writes the instrumented tier's replay bundle (#386) when `revokt.writeDeviceBundle` names a directory: the build's
 * `deviceReplayBundle` task runs it, and revokt-android's test APK carries the directory as its `replay/` assets.
 * `corpus.tsv` is the committed corpus (`<name> TAB <base64 DER>` per input, in corpus order; it is generated, so it
 * is built here rather than committed; the APK deflates it to about 175 KB), `images.tsv` the matrix's emulator images
 * (`<key> TAB <version>`), `pending.tsv` the images whose recording is pending an issue (#471), and
 * `recordings/<key>.tsv` each image's committed recording, which `CertificateFactoryReplayTest` compares its device's
 * view with.
 */
class DeviceBundleWriterTest {
    @Test
    fun `the device replay bundle is written when requested`() {
        val path = System.getProperty("revokt.writeDeviceBundle") ?: return
        val dir = File(path)
        dir.deleteRecursively()
        File(dir, "recordings").mkdirs()
        File(dir, "corpus.tsv").bufferedWriter().use { w ->
            for (input in AndroidImages.inputs) {
                require(
                    input.name.none { it == '\t' || it == '\n' },
                ) { "${input.name}: a tab or a newline in its name" }
                w
                    .append(input.name)
                    .append('\t')
                    .append(Base64.getEncoder().encodeToString(input.der))
                    .append('\n')
            }
        }
        File(dir, "images.tsv").writeText(AndroidImages.matrix.joinToString("") { "${it.key}\t${it.version}\n" })
        // The images pending #471, with the probe the device test checks: `<key> TAB <issue> TAB <probe input name>`.
        File(dir, "pending.tsv").writeText(
            AndroidImages.pending.entries.joinToString(
                "",
            ) { "${it.key}\t${it.value}\t${AndroidImages.STRICT_DER_PROBE}\n" },
        )
        val source = AndroidImages::class.java.getResource(AndroidImages.DIR)?.let { File(it.toURI()) }
        source?.listFiles { f -> f.name.endsWith(".tsv") }?.forEach { it.copyTo(File(dir, "recordings/${it.name}")) }
        println(
            "device replay bundle: ${AndroidImages.inputs.size} inputs, ${AndroidImages.matrix.size} images in $dir",
        )
    }
}
