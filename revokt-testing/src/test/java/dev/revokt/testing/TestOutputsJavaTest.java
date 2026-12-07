// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.revokt.ChainSource;
import dev.revokt.CrliteQueryResult;
import dev.revokt.Dataset;
import dev.revokt.DiagnosticCode;
import dev.revokt.Enforcement;
import dev.revokt.EngineErrorProducer;
import dev.revokt.ExemptionContext;
import dev.revokt.FallbackReason;
import dev.revokt.FetchRequest;
import dev.revokt.Finding;
import dev.revokt.Freshness;
import dev.revokt.Layer;
import dev.revokt.PathStatus;
import dev.revokt.PolicyDiagnostic;
import dev.revokt.PresentedChain;
import dev.revokt.RevoktEvent;
import dev.revokt.RevoktLifecycle;
import dev.revokt.RevoktState;
import dev.revokt.RevoktStatus;
import dev.revokt.RevoktWarning;
import dev.revokt.Rule;
import dev.revokt.Severity;
import dev.revokt.SyncFailure;
import dev.revokt.SyncOutcome;
import dev.revokt.SyncResult;
import dev.revokt.TrustManagerStatus;
import dev.revokt.UnevaluatedReason;
import dev.revokt.Verdict;
import dev.revokt.WarningCode;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Type;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * The output-type factories from Java (spec testing.md "Java", test-plan.md {@code TestOutputsJavaTest}): one value
 * through every factory and every setter, and no function type or {@code kotlin.time} type in any signature.
 */
@Timeout(60)
class TestOutputsJavaTest {
    private static final byte[] KEY = new byte[32];

    @Test
    void everyFactoryAndSetterIsCallableFromJava() throws Exception {
        Finding.Path path = TestOutputs.path(PathStatus.FOUND, ChainSource.RECONSTRUCTED)
                .reason(null)
                .issuerSpkiSha256s(List.of(KEY))
                .anchorSha256(KEY)
                .build();
        Finding.Crlite crlite = TestOutputs.crlite(CrliteQueryResult.REVOKED)
                .issuerSpkiSha256(KEY)
                .coverageEndMillis(5L)
                .build();
        Finding.DataState state = TestOutputs.dataState(Dataset.CRLITE)
                .generationId("fake/1")
                .freshness(Freshness.RECORD_LAST_MODIFIED)
                .fromSeed(false)
                .sourceTimestampMillis(1L)
                .ageMillis(2L)
                .pending(false)
                .seedFormat(null)
                .stale(true)
                .rules(Set.of(Rule.STALE))
                .build();
        List<Finding> findings = List.of(
                TestOutputs.unsupportedAlgorithm("1.2.3", Layer.PATH, true),
                TestOutputs.verifierError("1.2.3", "fault"),
                TestOutputs.fallbackNotUsed(FallbackReason.DISABLED),
                TestOutputs.algorithmIdMismatch(0),
                TestOutputs.engineError("fault", EngineErrorProducer.BOUNDARY),
                TestOutputs.engineError("fault", EngineErrorProducer.ENGINE, "fake"),
                TestOutputs.exempted(Rule.NO_SCTS),
                TestOutputs.pathHit(Rule.ONECRL, Dataset.ONECRL, new byte[32], true, "record-1"),
                TestOutputs.pathHit(Rule.DENYLIST, Dataset.DENYLIST, new byte[32], false));
        Verdict.Accepted accepted = TestOutputs.accepted(path)
                .rules(Set.of(Rule.NO_SCTS))
                .findings(findings)
                .elapsedNanos(3L)
                .crlite(crlite)
                .dataStates(Map.of(Dataset.CRLITE, state))
                .build();
        Verdict.Rejected rejected = TestOutputs.rejected(Rule.REVOKED, path)
                .rules(Set.of(Rule.REVOKED, Rule.STALE))
                .findings(Collections.emptyList())
                .elapsedNanos(4L)
                .crlite(crlite)
                .dataStates(Map.of(Dataset.CRLITE, state))
                .build();
        assertEquals(Rule.REVOKED, rejected.getRule());
        assertEquals(9, accepted.getFindings().size());

        X509Certificate leaf = FakePki.INSTANCE.leaf(FakePki.INSTANCE.nextSerial(), false, FakePki.INSTANCE.getCa())
                .getCertificate();
        PresentedChain chain = TestOutputs.presentedChain(List.of(leaf.getEncoded()));
        assertEquals(chain, TestOutputs.presentedChainOf(List.of(leaf)));
        ExemptionContext context = TestOutputs.exemptionContext(Rule.NO_SCTS, chain, path, 6L)
                .host("Foo.Example.")
                .dataStates(Map.of(Dataset.CRLITE, state))
                .build();
        assertEquals("foo.example", context.getHost());

        PolicyDiagnostic diagnostic = TestOutputs.policyDiagnostic(
                DiagnosticCode.FORMAT_UNSUPPORTED, Severity.ERROR, "m");
        PolicyDiagnostic full = TestOutputs.policyDiagnostic(
                DiagnosticCode.FORMAT_UNSUPPORTED, Severity.ERROR, "m", Rule.NO_DATA, Dataset.CRLITE);
        assertNull(diagnostic.getRule());
        assertEquals(Dataset.CRLITE, full.getDataset());
        RevoktWarning warning = TestOutputs.revoktWarning(WarningCode.SEED_UNREADABLE, "m");
        assertEquals(Dataset.CRLITE, TestOutputs.revoktWarning(WarningCode.SEED_UNREADABLE, "m", Dataset.CRLITE)
                .getDataset());

        SyncFailure failure = SyncFailure.values()[0];
        SyncResult sync = TestOutputs.syncResult(failure.getOutcome(), 7L)
                .installed(Map.of(Dataset.CRLITE, "fake/1"))
                .sourceId("source")
                .dataset(Dataset.CRLITE)
                .failure(failure)
                .httpStatus(500)
                .cause(new IllegalStateException("cause"))
                .warnings(List.of(warning))
                .build();
        RevoktEvent event = TestOutputs.revoktEvent(1L, 8L, KEY, rejected, Enforcement.ENFORCE)
                .policyEpoch(2L)
                .host("foo.example")
                .leafSerial(new byte[] {1})
                .shadowVerdict(accepted)
                .build();
        assertTrue(event.getEnforced());

        RevoktStatus status = TestOutputs.revoktStatus()
                .evaluations(1L)
                .rejects(Map.of(Rule.REVOKED, 1L))
                .wouldRejects(Map.of(Rule.REVOKED, 1L))
                .shadowWouldRejects(Map.of(Rule.REVOKED, 1L))
                .fired(Map.of(Rule.REVOKED, 1L))
                .exempted(Map.of(Rule.NO_SCTS, 1L))
                .noData(Map.of(Dataset.CRLITE, 1L))
                .stale(Map.of(Dataset.CRLITE, 1L))
                .noIssuer(Collections.emptyMap())
                .parseFailed(Collections.emptyMap())
                .chainSources(Map.of(ChainSource.RECONSTRUCTED, 1L))
                .fallbackUsed(1L)
                .verifierErrors(1L)
                .candidatesDropped(1L)
                .verdictCacheHits(1L)
                .storeFailures(1L)
                .trustManagerCount(1)
                .droppedEvents(1L)
                .droppedRejectedEvents(1L)
                .listenerFailures(1L)
                .unevaluated(Map.of(UnevaluatedReason.values()[0], 1L))
                .readinessWaits(1L)
                .readinessTimeouts(1L)
                .readinessWaitNanosTotal(1L)
                .pendingAllows(Map.of(Dataset.CRLITE, 1L))
                .build();
        assertEquals(1L, status.getRejects().get(Rule.REVOKED));
        TrustManagerStatus tm = TestOutputs.trustManagerStatus()
                .anchorCount(1)
                .anchorSnapshotId(2L)
                .anchorSnapshotAgeMillis(3L)
                .pathCacheHits(4L)
                .verdictCacheHits(5L)
                .anchorRefreshFailures(6L)
                .lastAnchorRefreshFailedAtMillis(7L)
                .build();
        assertEquals(6L, tm.getAnchorRefreshFailures());
        RevoktState revoktState = TestOutputs.revoktState(RevoktLifecycle.STARTED, Enforcement.ENFORCE)
                .storageFallback(false)
                .ready(true)
                .dataStates(Map.of(Dataset.CRLITE, state))
                .unsupportedOids(Set.of("1.2.3"))
                .signedSourceFailing(true)
                .signedSourceFailingSinceMillis(9L)
                .lastSync(sync)
                .nextSyncAtMillis(10L)
                .warnings(List.of(warning))
                .diagnostics(List.of(diagnostic))
                .build();
        assertEquals(Long.valueOf(9L), revoktState.getSignedSourceFailingSinceMillis());
        assertEquals(Dataset.CRLITE, sync.getDataset());
        FetchRequest request = TestOutputs.fetchRequest("https://example.test/", 1L)
                .headers(Map.of("User-Agent", "revokt-test"))
                .header("If-None-Match", "\"1\"")
                .timeoutMillis(1_000L)
                .build();
        assertEquals(2, request.getHeaders().size());
    }

    @Test
    void noSignatureCarriesAFunctionTypeOrAKotlinTimeType() {
        List<Class<?>> classes = new ArrayList<>();
        classes.add(TestOutputs.class);
        for (Class<?> nested : TestOutputs.class.getDeclaredClasses()) {
            if (Modifier.isPublic(nested.getModifiers())) {
                classes.add(nested);
            }
        }
        assertTrue(classes.size() > 1);
        for (Class<?> type : classes) {
            for (Method method : type.getDeclaredMethods()) {
                if (!Modifier.isPublic(method.getModifiers()) || method.isSynthetic()) {
                    continue;
                }
                List<Type> types = new ArrayList<>(List.of(method.getGenericParameterTypes()));
                types.add(method.getGenericReturnType());
                for (Type t : types) {
                    String name = t.getTypeName();
                    assertFalse(name.contains("kotlin.jvm.functions") || name.contains("kotlin.time"), method + ": " + name);
                }
            }
        }
    }
}
