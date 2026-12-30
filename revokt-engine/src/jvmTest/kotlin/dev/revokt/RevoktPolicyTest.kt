// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.evaluate.EPOCH
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.generation
import dev.revokt.engine.evaluate.served
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.policy.PolicyTable
import dev.revokt.engine.policy.Preset
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.fixture
import dev.revokt.testing.Honest
import okio.ByteString.Companion.toByteString
import java.time.Duration
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds

/**
 * `RevoktPolicy`, its `Builder` and `Staleness` as spec §4 declares them and §8 fills the presets (#123). The builder
 * cases are §4's builder comments (`exemptAnchors`, `rejectStaleAfter`) and the §8 enterprise-CA recipe.
 */
@OptIn(RevoktTestingApi::class)
class RevoktPolicyTest {
    private val day = 24L * 60 * 60 * 1_000
    private val privateCa = ByteArray(32) { 7 }

    private fun exempted(policy: RevoktPolicy): List<Rule> = Rule.entries.filter { policy.exemption(it) != null }

    private fun context(anchor: ByteArray?) =
        ExemptionContext
            .Builder()
            .rule(Rule.NO_DATA)
            .chain(PresentedChain.Builder().certificates(listOf(TestCert().der)).build())
            .path(
                Finding.Path
                    .Builder()
                    .status(PathStatus.FOUND)
                    .source(ChainSource.RECONSTRUCTED)
                    .anchorSha256(anchor)
                    .build(),
            ).nowMillis(1_700_000_000_000)
            .build()

    @Test
    fun `the presets read the section 8 table`() {
        for ((policy, preset) in listOf(RevoktPolicy.DEFAULT to Preset.DEFAULT, RevoktPolicy.STRICT to Preset.STRICT)) {
            val table = PolicyTable.preset(preset)
            for (rule in Rule.entries) assertEquals(table.outcome(rule), policy.outcome(rule), "$preset $rule")
            assertEquals(emptyList(), exempted(policy))
            assertEquals(setOf(Dataset.CRLITE), policy.requiredDatasets)
            for (dataset in Dataset.entries) {
                val s = table.staleness[dataset]
                assertEquals(
                    s?.let { Staleness.ofMillis(it.staleAfterMillis, it.rejectStaleAfterMillis) },
                    policy.staleness(dataset),
                )
            }
            assertEquals(day, policy.signedSourceFailingAfterMillis)
            assertEquals(Duration.ofDays(1), policy.signedSourceFailingAfter())
        }
        assertEquals(Staleness.ofMillis(3 * day, null), RevoktPolicy.DEFAULT.staleness(Dataset.CRLITE))
        assertEquals(Staleness.ofMillis(3 * day, 30 * day), RevoktPolicy.STRICT.staleness(Dataset.CRLITE))
    }

    @Test
    fun `rule STALE REJECT on DEFAULT leaves the reject threshold null`() {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.STALE, Outcome.REJECT)
                .build()
        assertEquals(Outcome.REJECT, policy.outcome(Rule.STALE))
        assertNull(policy.staleness(Dataset.CRLITE)!!.rejectStaleAfterMillis)
        assertEquals(3 * day, policy.staleness(Dataset.CRLITE)!!.staleAfterMillis)
    }

    @Test
    fun `exemptAnchors on DEFAULT covers the rejecting rules at its call, never evidence or the empty path`() {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.NO_SCTS, Outcome.REJECT)
                .exemptAnchors(listOf(privateCa))
                .build()
        // STALE still allows at the call; REVOKED is evidence; NO_ISSUER is empty-path.
        assertEquals(listOf(Rule.NO_DATA, Rule.NO_SCTS), exempted(policy))
        for (rule in exempted(policy)) {
            assertTrue(policy.exemption(rule)!!.isExempt(context(privateCa)), "$rule under the private CA")
            assertFalse(policy.exemption(rule)!!.isExempt(context(ByteArray(32))), "$rule under another anchor")
            assertFalse(policy.exemption(rule)!!.isExempt(context(null)), "$rule on an empty path")
        }
    }

    @Test
    fun `exemptAnchors on STRICT is the enterprise-CA recipe`() {
        val policy =
            RevoktPolicy.STRICT
                .newBuilder()
                .exemptAnchors(listOf(privateCa))
                .build()
        assertEquals(
            listOf(
                Rule.NO_DATA,
                Rule.NOT_ENROLLED,
                Rule.NO_SCTS,
                Rule.ISSUER_UNKNOWN_TO_MOZILLA,
                Rule.MTC_UNCHECKED,
                Rule.CT_UNVERIFIED,
                Rule.CT_LIST_UNUSABLE,
                Rule.STALE,
            ),
            exempted(policy),
        )
    }

    @Test
    fun `exemptAnchors applies at its call position`() {
        val narrower = Exemption { false }
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exemptAnchors(listOf(privateCa))
                .exempt(Rule.NO_DATA, narrower)
                .rule(Rule.NO_SCTS, Outcome.REJECT)
                .build()
        assertSame(narrower, policy.exemption(Rule.NO_DATA), "a later exempt() wins")
        assertNull(policy.exemption(Rule.NO_SCTS), "a rule raised to REJECT after the call is not covered")

        val earlier =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exempt(Rule.NO_DATA, narrower)
                .exemptAnchors(listOf(privateCa))
                .build()
        assertNotEquals(narrower, earlier.exemption(Rule.NO_DATA), "a later exemptAnchors replaces an earlier exempt()")
    }

    @Test
    fun `exemptAnchors copies the anchors when it is called`() {
        val anchor = privateCa.copyOf()
        val anchors = mutableListOf(anchor)
        val builder = RevoktPolicy.DEFAULT.newBuilder().exemptAnchors(anchors)
        anchor.fill(0)
        anchors.clear()
        assertTrue(builder.build().exemption(Rule.NO_DATA)!!.isExempt(context(privateCa)))
    }

    @Test
    fun `distrustWhen replaces the condition, null clears it, and a derived policy keeps it`() {
        fun condition(distrusts: String) =
            DistrustCondition.parse(
                """{"conditionFormat":1,"facts":1,"expression":"e",""" +
                    """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},"distrusts":"$distrusts"}""",
            )
        for (preset in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            assertNull(preset.distrustCondition)
            val builder = preset.newBuilder().distrustWhen(condition("10"))
            val first = builder.build()
            assertEquals(condition("10"), first.distrustCondition)
            assertEquals(condition("10"), first.newBuilder().build().distrustCondition)
            assertTrue("DistrustCondition(e)" in first.toString(), first.toString())
            assertEquals(
                condition("80"),
                builder.distrustWhen(condition("80")).build().distrustCondition,
            )
            assertEquals(condition("10"), first.distrustCondition, "a built policy stays")
            assertNull(builder.distrustWhen(null).build().distrustCondition)
            assertEquals(Outcome.REJECT, first.outcome(Rule.DISTRUST_CONDITION))
            assertEquals(Outcome.REJECT, first.outcome(Rule.DISTRUST_CONDITION_UNCHECKED))
        }
    }

    @Test
    fun `exempt replaces, clearExemption removes`() {
        val first = Exemption { true }
        val second = Exemption { false }
        val builder =
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(Rule.NO_ISSUER, first)
                .exempt(Rule.NO_ISSUER, second)
        assertSame(second, builder.build().exemption(Rule.NO_ISSUER))
        assertNull(builder.clearExemption(Rule.NO_ISSUER).build().exemption(Rule.NO_ISSUER))
        assertNull(
            RevoktPolicy.STRICT
                .newBuilder()
                .clearExemption(Rule.NO_ISSUER)
                .build()
                .exemption(Rule.NO_ISSUER),
        )
    }

    @Test
    fun `ONECRL is exempt only through an explicit exempt(), never exemptAnchors, and DENYLIST and CRLSET never`() {
        // onecrl.md §4 "Exemptions": the enterprise-CA case, by an explicit exempt() only.
        for (preset in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            assertNull(
                preset
                    .newBuilder()
                    .exemptAnchors(listOf(privateCa))
                    .build()
                    .exemption(Rule.ONECRL),
                "$preset",
            )
            val policy =
                preset
                    .newBuilder()
                    .exempt(Rule.ONECRL, Exemption.anchorIn(listOf(privateCa)))
                    .build()
            val exemption = policy.exemption(Rule.ONECRL)!!
            assertTrue(exemption.isExempt(context(privateCa)), "$preset under the private CA")
            assertFalse(exemption.isExempt(context(ByteArray(32))), "$preset under another anchor")
            assertFalse(exemption.isExempt(context(null)), "$preset on an empty path")
            // A later exemptAnchors keeps it: it never touches an evidence rule.
            assertSame(
                exemption,
                policy
                    .newBuilder()
                    .exemptAnchors(listOf(privateCa))
                    .build()
                    .exemption(Rule.ONECRL),
            )
        }
        assertTrue(Rule.ONECRL.exemptable)
        for (rule in listOf(Rule.DENYLIST, Rule.CRLSET)) {
            assertFalse(rule.exemptable, "$rule")
            assertTrue(
                "$rule" in
                    message {
                        RevoktPolicy.DEFAULT
                            .newBuilder()
                            .exempt(rule, Exemption.anchorIn(listOf(privateCa)))
                            .build()
                    },
            )
        }
    }

    @Test
    fun `a predicate that reads no anchor, passed to exempt(ONECRL), exempts a OneCRL hit`() {
        // onecrl.md §4: any predicate passed to an explicit exempt(); anchorIn is an example, not a limit.
        val h = Honest()
        val honest = h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
        val listed =
            h.intermediate.der
                .toByteString()
                .sha256()
        val onecrl =
            PathEvidence { path, i ->
                if (requireNotNull(path[i]).bytesHash ==
                    listed
                ) {
                    listOf("rec-i")
                } else {
                    emptyList()
                }
            }
        val generation =
            GenerationSnapshot(
                EPOCH,
                mapOf(
                    Dataset.CRLITE to generation().served(),
                    Dataset.ONECRL to generation().copy(pathEvidence = onecrl),
                ),
            )
        val hostOnly =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exempt(Rule.ONECRL, Exemption.hostSuffixIn(listOf("intranet.test")))
                .build()
        val rig = EvaluatorRig(honest, policy = hostOnly, generation = generation)
        val chain = listOf(h.leaf.der, h.intermediate.der)
        val exempt = rig.presented(chain, host = "app.intranet.test")
        assertIs<Verdict.Accepted>(exempt)
        assertEquals(setOf(Rule.ONECRL), exempt.firedRules)
        assertEquals(listOf(Rule.ONECRL), exempt.findings.filterIsInstance<Finding.Exempted>().map { it.rule })
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(rig.presented(chain, host = "other.test")).rejectingRule)
    }

    @Test
    fun `exemptAnchors leaves NO_ISSUER alone, since it fires only on an empty reported path`() {
        val anchors =
            RevoktPolicy.STRICT
                .newBuilder()
                .exemptAnchors(listOf(privateCa))
                .build()
        assertNull(anchors.exemption(Rule.NO_ISSUER))
    }

    @Test
    fun `rejectStaleAfter sets or clears only the reject threshold, and creates a missing entry`() {
        val strict = RevoktPolicy.STRICT.newBuilder()
        assertEquals(
            Staleness.ofMillis(3 * day, null),
            strict.rejectStaleAfter(Dataset.CRLITE, null).build().staleness(Dataset.CRLITE),
        )
        assertEquals(
            Staleness.ofMillis(3 * day, 10 * day),
            strict.rejectStaleAfter(Dataset.CRLITE, Duration.ofDays(10)).build().staleness(Dataset.CRLITE),
        )
        val cleared = RevoktPolicy.DEFAULT.newBuilder().clearStaleness(Dataset.CRLITE)
        assertNull(cleared.build().staleness(Dataset.CRLITE))
        assertNull(
            cleared.rejectStaleAfterMillis(Dataset.CRLITE, null).build().staleness(Dataset.CRLITE),
            "null on no entry",
        )
        assertEquals(
            Staleness.ofMillis(5 * day, 5 * day),
            cleared.rejectStaleAfterMillis(Dataset.CRLITE, 5 * day).build().staleness(Dataset.CRLITE),
        )
        assertEquals(
            Staleness.ofMillis(3 * day, 4 * day),
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rejectStaleAfter(
                    Dataset.CRLITE,
                    4.days,
                ).build()
                .staleness(Dataset.CRLITE),
        )
    }

    @Test
    fun `build throws when a reject threshold is below its loud threshold`() {
        assertTrue(
            "rejectStaleAfter" in
                message {
                    RevoktPolicy.DEFAULT
                        .newBuilder()
                        .rejectStaleAfterMillis(Dataset.CRLITE, day)
                        .build()
                },
        )
        message {
            RevoktPolicy.DEFAULT
                .newBuilder()
                .staleness(
                    Dataset.CRLITE,
                    Staleness.ofMillis(2 * day, day),
                ).build()
        }
        // Equal thresholds build, and a bad entry replaced before build() is not checked.
        RevoktPolicy.DEFAULT
            .newBuilder()
            .rejectStaleAfterMillis(Dataset.CRLITE, 3 * day)
            .build()
        RevoktPolicy.DEFAULT
            .newBuilder()
            .staleness(Dataset.CRLITE, Staleness.ofMillis(2 * day, day))
            .staleness(Dataset.CRLITE, Staleness.ofMillis(day, null))
            .build()
    }

    @Test
    fun `build throws for an exemption on a rule that is not exemptable`() {
        for (rule in Rule.entries.filter { !it.exemptable }) {
            assertTrue(
                "$rule" in
                    message {
                        RevoktPolicy.STRICT
                            .newBuilder()
                            .exempt(rule, Exemption { true })
                            .build()
                    },
            )
        }
        for (rule in Rule.entries.filter { it.exemptable }) {
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(rule, Exemption { true })
                .build()
        }
    }

    @Test
    fun `the time fields in millis, java time and kotlin time`() {
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .signedSourceFailingAfter(6.hours)
                .build()
        assertEquals(6 * 60 * 60 * 1_000L, policy.signedSourceFailingAfterMillis)
        val other =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .signedSourceFailingAfter(Duration.ofSeconds(2))
                .signedSourceFailingAfterMillis(8)
                .build()
        assertEquals(8L, other.signedSourceFailingAfterMillis)
        assertEquals(
            Duration.ofMillis(1_500),
            RevoktPolicy.DEFAULT
                .newBuilder()
                .signedSourceFailingAfter(1500.milliseconds)
                .build()
                .signedSourceFailingAfter(),
        )
        for (bad in listOf<RevoktPolicy.Builder.() -> Any>(
            { signedSourceFailingAfterMillis(-1) },
            { signedSourceFailingAfter(Duration.ofMillis(-1)) },
            { signedSourceFailingAfter((-1).milliseconds) },
            { rejectStaleAfterMillis(Dataset.CRLITE, -1) },
        )) {
            message { RevoktPolicy.DEFAULT.newBuilder().bad() }
        }
        // A java.time.Duration beyond Long milliseconds is an argument error too, not an ArithmeticException.
        val huge = Duration.ofSeconds(Long.MAX_VALUE)
        for ((name, overflow) in listOf<Pair<String, RevoktPolicy.Builder.() -> Any>>(
            "signedSourceFailingAfter" to { signedSourceFailingAfter(huge) },
            "rejectStaleAfter" to { rejectStaleAfter(Dataset.CRLITE, huge) },
        )) {
            val e = assertFailsWith<IllegalArgumentException> { RevoktPolicy.DEFAULT.newBuilder().overflow() }
            assertTrue(name in e.message!! && e.cause is ArithmeticException, "$name: $e")
        }
    }

    @Test
    fun `a negative duration under a millisecond and an infinite one throw, in each form that takes one`() {
        val infinite = kotlin.time.Duration.INFINITE

        fun builder() = RevoktPolicy.DEFAULT.newBuilder()
        val bad =
            listOf<Pair<String, () -> Any>>(
                "signedSourceFailingAfter" to { builder().signedSourceFailingAfter(Duration.ofNanos(-1)) },
                "signedSourceFailingAfter" to { builder().signedSourceFailingAfter((-1).nanoseconds) },
                "signedSourceFailingAfter" to { builder().signedSourceFailingAfter(infinite) },
                "signedSourceFailingAfter" to { builder().signedSourceFailingAfter(-infinite) },
                "rejectStaleAfter" to { builder().rejectStaleAfter(Dataset.CRLITE, Duration.ofNanos(-1)) },
                "rejectStaleAfter" to { builder().rejectStaleAfter(Dataset.CRLITE, (-1).nanoseconds) },
                "rejectStaleAfter" to { builder().rejectStaleAfter(Dataset.CRLITE, infinite) },
                "staleAfter" to { Staleness.of(Duration.ofNanos(-1), null) },
                "staleAfter" to { Staleness.of((-1).nanoseconds, null) },
                "staleAfter" to { Staleness.of(infinite, null) },
                "rejectStaleAfter" to { Staleness.of(Duration.ZERO, Duration.ofNanos(-1)) },
                "rejectStaleAfter" to { Staleness.of(0.days, (-1).nanoseconds) },
                "rejectStaleAfter" to { Staleness.of(0.days, infinite) },
            )
        val accepted = ArrayList<Int>()
        bad.forEachIndexed { i, (name, call) ->
            try {
                call()
                accepted += i
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message.orEmpty().startsWith(name), "$i: $e")
            }
        }
        assertEquals(emptyList(), accepted, "accepted cases")
        // A positive one truncates toward zero.
        assertEquals(Staleness.ofMillis(0, 1), Staleness.of(Duration.ofNanos(999_999), Duration.ofNanos(1_999_999)))
        assertEquals(Staleness.ofMillis(0, 1), Staleness.of(999_999.nanoseconds, 1_999_999.nanoseconds))
    }

    @Test
    fun `requiredDatasets is a read-only copy`() {
        val given = mutableSetOf(Dataset.CRLITE)
        val builder = RevoktPolicy.DEFAULT.newBuilder().requiredDatasets(given)
        given.clear()
        val policy = builder.build()
        assertEquals(setOf(Dataset.CRLITE), policy.requiredDatasets)
        assertFailsWith<UnsupportedOperationException> {
            @Suppress("UNCHECKED_CAST") // a Java caller can cast the read-only view; it must not mutate the policy
            (policy.requiredDatasets as MutableSet<Dataset>).clear()
        }
        assertEquals(
            emptySet(),
            RevoktPolicy.STRICT
                .newBuilder()
                .requiredDatasets(emptySet())
                .build()
                .requiredDatasets,
        )
    }

    @Test
    fun `a derived policy's builder keeps its values and preset, and a built policy is independent of its builder`() {
        val builder =
            RevoktPolicy.STRICT
                .newBuilder()
                .rule(
                    Rule.NO_SCTS,
                    Outcome.ALLOW,
                ).exempt(
                    Rule.NO_DATA,
                    Exemption {
                        true
                    },
                )
        val first = builder.build()
        builder.rule(Rule.NO_SCTS, Outcome.REJECT).clearExemption(Rule.NO_DATA).signedSourceFailingAfterMillis(1)
        assertEquals(Outcome.ALLOW, first.outcome(Rule.NO_SCTS))
        assertTrue(first.exemption(Rule.NO_DATA) != null)
        assertEquals(day, first.signedSourceFailingAfterMillis)

        val again = first.newBuilder().build()
        assertEquals(Preset.STRICT, again.form.preset)
        for (rule in Rule.entries) assertEquals(first.outcome(rule), again.outcome(rule))
        assertSame(first.exemption(Rule.NO_DATA), again.exemption(Rule.NO_DATA))
        assertEquals(first.staleness(Dataset.CRLITE), again.staleness(Dataset.CRLITE))
        assertEquals(
            Preset.DEFAULT,
            RevoktPolicy.DEFAULT
                .newBuilder()
                .build()
                .form.preset,
        )
    }

    @Test
    fun `Staleness from millis, java time and kotlin time`() {
        val millis = Staleness.ofMillis(3 * day, 30 * day)
        val java = Staleness.of(Duration.ofDays(3), Duration.ofDays(30))
        val kotlin = Staleness.of(3.days, 30.days)
        for (same in listOf(java, kotlin)) {
            assertEquals(millis, same)
            assertEquals(millis.hashCode(), same.hashCode())
            assertEquals(millis.toString(), same.toString())
        }
        assertEquals(Duration.ofDays(3), millis.staleAfter())
        assertEquals(Duration.ofDays(30), millis.rejectStaleAfter())
        assertNull(Staleness.of(Duration.ofDays(3), null).rejectStaleAfter())
        assertEquals(Staleness.ofMillis(3 * day, null), Staleness.of(3.days, null))
        assertNotEquals(millis, Staleness.ofMillis(3 * day, null))
        assertNotEquals(millis, Staleness.ofMillis(2 * day, 30 * day))
        assertNotEquals<Any>(millis, "staleness")
        assertTrue("staleAfterMillis=" in millis.toString() && "rejectStaleAfterMillis=" in millis.toString())
        // Accepted here; the builder's build() refuses it.
        Staleness.ofMillis(2 * day, day)
        message { Staleness.ofMillis(-1, null) }
        message { Staleness.ofMillis(0, -1) }
        assertTrue("staleAfter" in message { Staleness.of(Duration.ofSeconds(Long.MAX_VALUE), null) })
        assertTrue("rejectStaleAfter" in message { Staleness.of(Duration.ZERO, Duration.ofSeconds(Long.MAX_VALUE)) })
    }

    @Test
    fun `the current minor is the build's`() {
        val version = checkNotNull(System.getProperty("revokt.version")) { "the build passes revokt.version" }
        assertEquals(
            version
                .substringBefore("-")
                .split(".")
                .take(2)
                .joinToString("."),
            PolicyTable.CURRENT_MINOR,
        )
    }
}
