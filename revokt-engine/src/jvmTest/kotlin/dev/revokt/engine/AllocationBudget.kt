// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine

import org.junit.jupiter.api.Assumptions.assumeTrue
import java.lang.management.ManagementFactory
import kotlin.test.fail

/**
 * Spec §6.5's allocation measurement protocol, shared by every decoder with a budget: HotSpot's per-thread allocation
 * counter (`com.sun.management.ThreadMXBean`), read around one decode on the measuring thread, after a warm-up on that
 * same thread of one [accepted] and one [rejected] input (the error path loads classes of its own), so that
 * per-process class loading does not count. Each decoder's budget is its own; this class only measures and reports.
 */
internal class AllocationBudget(
    accepted: () -> Unit,
    rejected: () -> Unit,
) {
    /** The warm-up, run once per thread on the first [warmUp]. */
    private val warmed =
        ThreadLocal.withInitial {
            accepted()
            rejected()
            true
        }

    /** Runs the warm-up decodes on this thread, once; later calls do nothing. */
    fun warmUp() {
        warmed.get()
    }

    /** The bytes this thread allocates running [block], after the warm-up, or -1 without a counter. */
    inline fun <T> allocated(block: () -> T): Pair<T, Long> {
        warmUp()
        val before = current()
        val result = block()
        return result to (if (before < 0) -1 else current() - before)
    }

    /**
     * One measured input: [bytes] allocated decoding [len] bytes, against the decoder's [bound].
     */
    class Measured(
        val name: String,
        val len: Int,
        val bytes: Long,
        val bound: Long,
    ) {
        val over: Boolean get() = bytes !in 0..bound

        override fun toString(): String = "$name: $len bytes in, $bytes allocated budget $bound"
    }

    companion object {
        private val vm: String = System.getProperty("java.vm.name").orEmpty()

        /** The counter, or null off HotSpot or where it is unsupported or disabled (the budget is then not checked). */
        private val threads: com.sun.management.ThreadMXBean? =
            if ("HotSpot" in vm || "OpenJDK" in vm) {
                (ManagementFactory.getThreadMXBean() as? com.sun.management.ThreadMXBean)
                    ?.takeIf { it.isThreadAllocatedMemorySupported && it.isThreadAllocatedMemoryEnabled }
            } else {
                null
            }

        val supported: Boolean get() = threads != null

        private val reason =
            "spec §6.5 measures on HotSpot only, with a supported and enabled allocation counter (this VM: $vm)"

        /** Skips the calling test, with the reason, where the budgets are not measured. */
        fun assumeSupported() {
            assumeTrue(supported, reason)
        }

        /** This thread's allocated bytes so far, or -1 without a counter. */
        fun current(): Long = threads?.currentThreadAllocatedBytes ?: -1

        /**
         * Fails, naming every input over its budget, when any of [results] is; the caller measures every input first,
         * so one run reports them all.
         */
        fun assertWithin(
            decoder: String,
            results: List<Measured>,
        ) {
            val over = results.filter { it.over }
            if (over.isNotEmpty()) {
                fail("$decoder: ${over.size} of ${results.size} inputs over budget:\n" + over.joinToString("\n"))
            }
        }
    }
}
