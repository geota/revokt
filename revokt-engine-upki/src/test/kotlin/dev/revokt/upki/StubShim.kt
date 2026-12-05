// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.upki

import dev.revokt.ClubcardCorpus
import dev.revokt.CrliteQuery
import dev.revokt.CrliteSct
import dev.revokt.FilterFormat
import dev.revokt.GenerationFiles
import dev.revokt.RevoktInternalApi
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

/** A stand-in for the native shim: records every call and answers [answer]'s code. */
internal class StubShim : UpkiShim {
    class Check(
        val handle: Long,
        val serial: ByteArray,
        val issuerSpkiHash: ByteArray,
        val scts: List<UpkiShim.Sct>,
    )

    private val next = AtomicLong(0x1000)

    /** The config files opened, with the TOML each held when it was opened. */
    val opened = CopyOnWriteArrayList<Pair<Path, String>>()

    /** The handles handed out, in order. */
    val handles = CopyOnWriteArrayList<Long>()
    val freed = CopyOnWriteArrayList<Long>()
    val checks = CopyOnWriteArrayList<Check>()

    /** The code configNew answers; anything but 0 refuses the config. */
    @Volatile var openCode = 0

    /** What check answers (upki's code), or throws. */
    @Volatile var answer: (Check) -> Int = { UpkiResult.REVOCATION_NOT_COVERED }

    override fun configNew(configPath: Path): UpkiShim.Opened {
        opened += configPath to Files.readString(configPath)
        if (openCode != UpkiResult.OK) return UpkiShim.Opened(openCode, 0)
        val handle = next.getAndIncrement()
        handles += handle
        return UpkiShim.Opened(UpkiResult.OK, handle)
    }

    override fun configFree(handle: Long) {
        check(handle in handles && handle !in freed) { "free of $handle, handed out $handles, freed $freed" }
        freed += handle
    }

    override fun check(
        handle: Long,
        serial: ByteArray,
        issuerSpkiHash: ByteArray,
        scts: List<UpkiShim.Sct>,
    ): Int {
        check(handle in handles && handle !in freed) { "check on $handle after it was freed" }
        return Check(handle, serial, issuerSpkiHash, scts).also { checks += it }.let(answer)
    }
}

/** Queries and generations for the engine tests. */
internal object UpkiFixtures {
    val SYNTHETIC_V3 = "synthetic/synthetic.v3.filter"
    val SYNTHETIC_V4 = "synthetic/synthetic.v4.filter"

    fun sct(
        log: Int,
        timestamp: Long,
    ): CrliteSct =
        CrliteSct
            .Builder()
            .logId(ByteArray(32) { log.toByte() })
            .timestampMillis(timestamp)
            .build()

    fun query(vararg scts: CrliteSct): CrliteQuery =
        CrliteQuery
            .Builder()
            .issuerSpkiHash(ByteArray(32) { 7 })
            .serial(byteArrayOf(1, 2, 3))
            .scts(scts.toList())
            .build()

    fun generation(
        id: String = "g",
        path: String = SYNTHETIC_V3,
    ): GenerationFiles = ClubcardCorpus.generation(id, FilterFormat.V3, path)
}
