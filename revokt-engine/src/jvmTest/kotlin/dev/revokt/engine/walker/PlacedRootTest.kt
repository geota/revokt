// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.evaluate.ConditionWorld
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.testing.SymName
import kotlin.test.Test
import kotlin.test.assertEquals

/** Spec §4.2 "A full test": which last certificate of a named path is the root it ends at. */
class PlacedRootTest {
    private val cw = ConditionWorld()
    private val root = cw.root("A")
    private val index = CandidateIndex(cw.fixture(emptyList(), listOf(root)).snapshot)
    private var asked = 0

    private fun placed(
        vararg path: ByteArray,
        verify: () -> VerifyResult = { VerifyResult.INVALID },
    ): Boolean {
        asked = 0
        val verifier =
            object : SignatureVerifier {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = verify().also { asked++ }

                override fun unsupportedOids(): Set<String> = emptySet()
            }
        val certs = path.map { (CertificateParser.parse(it) as? CertificateParse.Parsed)?.certificate }
        val named = NamedPath(certs, index, verifier)
        return named.placed.also { assertEquals(it, named.placed, "worked out once") }
    }

    @Test
    fun `an anchor is a root by name and key, with nothing verified`() {
        assertEquals(true, placed(root.der))
        assertEquals(true, placed(cw.cross(root, cw.root("B")).der), "another certificate of its name and key")
        assertEquals(0, asked)
        assertEquals(false, placed(cw.ca("Other name", root, root.key).der), "its key under another name")
        assertEquals(false, placed(cw.ca("A", root).der), "its name on another key")
    }

    @Test
    fun `any other is a root only when it is self-issued and its own key verifies it`() {
        val own = cw.root("This host's own").der
        assertEquals(true, placed(own) { VerifyResult.VERIFIED })
        assertEquals(false, placed(own) { VerifyResult.INVALID })
        assertEquals(false, placed(own) { VerifyResult.UNSUPPORTED })
        assertEquals(false, placed(own) { error("a provider's failure") })
        val name = "This host's own"
        val respelt = cw.w.cert("respelt", SymName(name, printable = true).der(), SymName(name).der()).der
        assertEquals(true, placed(respelt) { VerifyResult.VERIFIED }, "one name in two encodings")
        assertEquals(false, placed(respelt) { VerifyResult.INVALID })
        assertEquals(false, placed(cw.ca("I", root).der) { VerifyResult.VERIFIED })
        assertEquals(0, asked, "an issuer of another name is not verified")
        assertEquals(false, placed(ByteArray(3)) { VerifyResult.VERIFIED }, "unreadable")
    }

    @Test
    fun `such a root ends a path only when every link of it verifies, once each at most`() {
        val own = cw.root("This host's own")
        val under = cw.ca("J", own)
        val path = arrayOf(cw.leaf(under).der, under.der, own.der)
        assertEquals(true, placed(*path) { VerifyResult.VERIFIED })
        assertEquals(path.size, asked, "the root's own signature and two links")
        for (bad in path.indices) {
            for (answer in listOf(VerifyResult.INVALID, VerifyResult.UNSUPPORTED)) {
                val known = placed(*path) { if (asked == bad) answer else VerifyResult.VERIFIED }
                assertEquals(false, known, "$bad $answer")
                assertEquals(bad + 1, asked, "nothing is verified after a failure")
            }
        }
        assertEquals(false, placed(path[0], ByteArray(3), path[2]) { VerifyResult.VERIFIED }, "one it cannot read")
        assertEquals(true, placed(path[0], ByteArray(3), root.der), "an anchor ends any path the platform names")
        assertEquals(0, asked)
    }
}
