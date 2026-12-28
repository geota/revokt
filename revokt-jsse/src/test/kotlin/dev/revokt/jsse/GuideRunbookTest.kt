// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.KeyPair
import java.security.Signature
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The emergency runbook of docs/guide/distrusting-keys.md, once from end to end over TLS. [App] is what the guide tells an
 * app to write; revokt has no such channel or store.
 */
@Timeout(value = 300, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class GuideRunbookTest : GuideFixtures() {
    @TempDir
    lateinit var dir: Path

    private val operator = rsaKeys()

    private class Instruction(
        val app: String,
        val number: Int,
        val condition: String,
        val signature: ByteArray,
    ) {
        val signed get() = signed(app, number, condition)

        companion object {
            fun signed(
                app: String,
                number: Int,
                condition: String,
            ): ByteArray = "distrust\n$app\n$number\n$condition".encodeToByteArray()
        }
    }

    private fun instruction(
        number: Int,
        condition: String,
        app: String = "example",
        key: KeyPair = operator,
    ): Instruction {
        val signer = Signature.getInstance("SHA256withRSA").apply { initSign(key.private) }
        signer.update(Instruction.signed(app, number, condition))
        return Instruction(app, number, condition, signer.sign())
    }

    private inner class App : AutoCloseable {
        private val file = dir.resolve("instruction")
        val revokt = starting { watch(Guide.json("p256-anywhere")) }
        val context: SSLContext = revokt.sslContext(platform)

        init {
            if (Files.exists(file)) enforce(revokt, stored().second)
        }

        private fun stored(): Pair<Int, String> =
            Files.readString(file).let { it.substringBefore('\n').toInt() to it.substringAfter('\n') }

        /** Whether the instruction was taken: checked, stored, enforced. */
        fun receive(given: Instruction): Boolean {
            val verifier = Signature.getInstance("SHA256withRSA").apply { initVerify(operator.public) }
            verifier.update(given.signed)
            if (!verifier.verify(given.signature) || given.app != "example") return false
            val next = given.number to given.condition
            if (Files.exists(file) && stored() != next && given.number <= stored().first) return false
            val written = Files.writeString(dir.resolve("instruction.new"), "${given.number}\n${given.condition}")
            Files.move(written, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            enforce(revokt, given.condition)
            return true
        }

        fun reaches(port: Int): Boolean {
            val failure = connect(context, port) ?: return true
            assertTrue(refusedByCondition(failure), "$failure")
            return false
        }

        override fun close() = revokt.close()
    }

    @Test
    fun `the runbook distrusts P-256 at once, keeps its channel, survives a restart and is undone`() {
        val broken = Guide.json("p256-anywhere")
        val first = instruction(1, broken)
        val undo = instruction(2, Guide.json("p256-issuers"))
        serving(p256Leaf) { server ->
            serving(clean, rsaLeafKeys) { channel ->
                App().use { app ->
                    // Twice, so that a session is cached that the change must not resume.
                    repeat(2) { assertTrue(app.reaches(server), "before") }
                    assertFalse(isEnforcing(app.revokt))
                    assertFalse(app.receive(instruction(1, broken, key = rsaKeys())), "another key")
                    assertFalse(app.receive(instruction(1, broken, app = "other")), "another app")
                    assertTrue(app.reaches(server), "a refused instruction changes nothing")
                    assertTrue(app.receive(first))
                    assertTrue(isEnforcing(app.revokt))
                    assertFalse(app.reaches(server), "a P-256 server")
                    assertTrue(app.reaches(channel), "the server that sends instructions")
                }
                App().use { app ->
                    assertTrue(isEnforcing(app.revokt), "after a restart")
                    assertFalse(app.reaches(server), "after a restart")
                    assertFalse(
                        app.receive(instruction(1, Guide.json("p256-issuers"))),
                        "the same number, other content",
                    )
                    assertTrue(app.receive(undo))
                    assertTrue(app.reaches(server), "undone")
                    assertFalse(app.receive(first), "a lower number")
                    assertTrue(app.reaches(server), "still undone")
                }
            }
        }
    }
}
