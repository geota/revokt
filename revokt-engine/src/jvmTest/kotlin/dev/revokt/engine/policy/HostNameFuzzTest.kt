// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.policy

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.normalisedHost
import java.net.InetAddress
import kotlin.random.Random
import kotlin.test.Test

/**
 * Spec §9.1 target "the distrust condition's host" (§4.1 "The host"): [HostName.read] answers for any text and never throws. A name it
 * reads is that text; an address it reads is one for the JDK, whose own text for that address it reads too. The input is
 * then an address itself, by its bytes. With `JAZZER_FUZZ` unset JUnit replays `HostNameFuzzTestInputs/`; the nightly job runs it with
 * `-max_len=4097`.
 */
class HostNameFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun read(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    @Test
    fun `every generated text that is read as an address is one for the JDK`() {
        val random = Random(20_261_229)
        val parts =
            listOf(
                ":",
                "::",
                ".",
                "0",
                "1",
                "ffff",
                "12345",
                "g",
                "255",
                "256",
                "01",
                "[",
                "]",
                "%",
                "en0",
                "192.0.2.1",
            )
        var addresses = 0
        repeat(200_000) {
            val text = List(random.nextInt(1, 12)) { parts.random(random) }.joinToString("")
            fuzzerTestOneInput(text.encodeToByteArray())
            if (HostName.read(text) == "") addresses++
        }
        check(addresses > 1_000) { "$addresses" }
    }

    companion object {
        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val host = normalisedHost(data.decodeToString())
            val read = HostName.read(host)
            check(read.isNullOrEmpty() || read == host) { "$host is read as $read" }
            if (read == "") {
                val address = checkNotNull(host).substringBefore('%').removeSurrounding("[", "]").removePrefix("[")
                // Never looked up: a text with a colon, and four numbers, are literals.
                check(':' in address || address.split('.').size == 4) { "$host is no address" }
                val jdk = InetAddress.getByName(address)
                check(HostName.read(jdk.hostAddress) == "") { "$host is ${jdk.hostAddress}" }
            }
            for (size in listOf(4, 16)) {
                if (data.size < size) continue
                val text = InetAddress.getByAddress(data.copyOf(size)).hostAddress
                check(HostName.read(text) == "") { "$text is an address" }
            }
        }
    }
}
