// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CtStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.ct.SctFixtures
import dev.revokt.engine.ct.SctFixtures.DAY
import dev.revokt.engine.ct.SctFixtures.Log
import dev.revokt.engine.ct.SctFixtures.Sig
import dev.revokt.engine.ct.SctFixtures.leaf
import dev.revokt.engine.ct.SctFixtures.sct
import dev.revokt.engine.evaluate.CtFixtures.Root
import dev.revokt.engine.evaluate.CtFixtures.ct
import dev.revokt.engine.evaluate.CtFixtures.logs
import dev.revokt.engine.evaluate.CtFixtures.path
import dev.revokt.engine.evaluate.CtFixtures.withLogs
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.parse.TestSct
import okio.ByteString
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Spec §5.7 "The decision" stated a second time, as what each finding means rather than as rows, and compared with the
 * evaluator over every combination of root, kind of path, state of the list, SCTs in the leaf and SCTs by TLS.
 */
class CtDecisionOracleTest {
    /** A list of SCTs by what it is worth alone: enough, enough only if the unjudged ones are good, or never enough. */
    private enum class Scts(
        val enough: Boolean,
        val perhaps: Boolean,
        vararg val items: ByteArray,
    ) {
        GOOD(true, true, sct(Log.A1), sct(Log.B1)),
        GOOD_AND_OPEN(true, true, sct(Log.A1), sct(Log.B2), sct(Log.ODD_KEY)),
        ONE_OPEN(false, true, sct(Log.A1), sct(Log.B1, Sig.UNSUPPORTED)),
        ALL_OPEN(false, true, sct(Log.A1, Sig.THROWS), sct(Log.ODD_KEY)),
        INVENTED(false, false, sct(Log.A1, Sig.INVALID), sct(Log.B1, Sig.INVALID)),
        ONE_OPERATOR(false, false, sct(Log.A1), sct(Log.A2), sct(Log.A3)),
        ONE_LOG_OPEN(false, false, sct(Log.ODD_KEY), sct(Log.ODD_KEY, nonce = 1)),
        UNLISTED(false, false, sct(Log.A1), sct(Log.UNKNOWN)),
        NONE(false, false),
    }

    private enum class ListState(
        val generation: DatasetGeneration?,
    ) {
        NO_SOURCE(null),
        PENDING(logs(null, pending = true)),
        ENDED_WITHOUT(logs(null)),
        FRESH(logs()),
        LAST_DAY(logs(ageMillis = 70 * DAY - 1)),
        TOO_OLD(logs(ageMillis = 70 * DAY)),
    }

    private data class Case(
        val root: Root,
        val mtc: Boolean,
        val list: ListState,
        val embedded: Scts,
        /** Null when the caller did not say. */
        val tls: Scts?,
    )

    /** What must be found: null where CT has no say. */
    private fun expected(case: Case): CtStatus? {
        val applies = !case.mtc && case.root != Root.ADDED
        val knows = case.list == ListState.FRESH || case.list == ListState.LAST_DAY
        val awaited = case.list == ListState.NO_SOURCE || case.list == ListState.PENDING
        val lists = listOfNotNull(case.embedded, case.tls)
        return when {
            !applies || awaited -> null
            !knows -> CtStatus.LIST_UNUSABLE
            lists.any { it.enough } -> CtStatus.MET
            lists.any { it.perhaps } -> CtStatus.SCT_NOT_JUDGED
            case.tls == null -> CtStatus.TLS_SCTS_NOT_OBSERVED
            else -> CtStatus.NOT_MET
        }
    }

    private fun evaluate(
        case: Case,
        policy: RevoktPolicy,
    ): Verdict {
        val leaf =
            leaf(
                case.embedded.items
                    .toList()
                    .ifEmpty { null },
            )
        val decision = path(leaf, case.root, mtc = case.mtc)
        val snapshot = withLogs(case.list.generation)
        return Run(
            listOf(ByteArray(1)),
            policy,
            snapshot,
            origins = CtFixtures.origins,
            clock = { SctFixtures.NOW },
            tlsScts = case.tls?.let(::received),
        ) { decision }.evaluate().verdict
    }

    private fun received(scts: Scts): ByteString =
        if (scts.items.isEmpty()) ByteString.EMPTY else TestSct.list(*scts.items).toByteString()

    private val cases: List<Case> =
        Root.entries.flatMap { root ->
            listOf(false, true).flatMap { mtc ->
                ListState.entries.flatMap { list ->
                    Scts.entries.flatMap { embedded ->
                        (Scts.entries + null).map { Case(root, mtc, list, embedded, it) }
                    }
                }
            }
        }

    @Test
    fun `the evaluator and the decision stated a second time agree on every combination`() {
        val seen = HashMap<CtStatus?, Int>()
        for (case in cases) {
            val expected = expected(case)
            seen.merge(expected, 1, Int::plus)
            val v = evaluate(case, RevoktPolicy.STRICT)
            assertEquals(expected, ct(v)?.status, "$case")
            val fires =
                when (expected) {
                    null, CtStatus.MET -> null
                    CtStatus.NOT_MET -> Rule.CT_NOT_MET
                    CtStatus.LIST_UNUSABLE -> Rule.CT_LIST_UNUSABLE
                    else -> Rule.CT_UNVERIFIED
                }
            assertEquals(setOfNotNull(fires, Rule.MTC_UNCHECKED.takeIf { case.mtc }), v.firedRules, "$case")
            // STRICT accepts exactly where the SCTs suffice or CT has no say.
            assertEquals(fires == null && !case.mtc, v is Verdict.Accepted, "$case")
            assertTrue(evaluate(case, RevoktPolicy.DEFAULT) is Verdict.Accepted, "$case")
        }
        assertEquals(CtStatus.entries.toSet() + null, seen.keys)
        assertEquals(4 * 2 * 6 * 9 * 10, cases.size)
    }
}
