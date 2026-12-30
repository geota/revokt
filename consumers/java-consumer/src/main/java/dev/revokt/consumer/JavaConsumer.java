// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
package dev.revokt.consumer;

import dev.revokt.CrliteChannel;
import dev.revokt.Dataset;
import dev.revokt.Enforcement;
import dev.revokt.Exemption;
import dev.revokt.ExemptionContext;
import dev.revokt.FetchRequest;
import dev.revokt.FetchResponse;
import dev.revokt.Finding;
import dev.revokt.HttpFetcher;
import dev.revokt.MozillaRemoteSettings;
import dev.revokt.Outcome;
import dev.revokt.PolicyDiagnostic;
import dev.revokt.RevoktEvent;
import dev.revokt.RevoktLimits;
import dev.revokt.RevoktListener;
import dev.revokt.RevoktPolicy;
import dev.revokt.RevoktCounters;
import dev.revokt.Rule;
import dev.revokt.SeedOpener;
import dev.revokt.SeedSource;
import dev.revokt.Severity;
import dev.revokt.Staleness;
import dev.revokt.SyncResult;
import dev.revokt.Verdict;
import dev.revokt.jsse.Revokt;
import dev.revokt.jsse.RevoktTrustManager;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * A Java caller of the published artifacts (spec §3.1 item 4, §4 public type rule, §9 {@code Rule} model [0.3]
 * rows). It sees the limits as static fields and the closed enums as plain enums; builds a policy with
 * {@code staleness} and {@code fireStaleAfter(Dataset, Duration)} and an {@link Exemption} written as a lambda over
 * {@link ExemptionContext}; registers a {@link RevoktListener} that implements only {@code onVerdict}; reads
 * {@code verdict.getRejectingRule()}, non-null on {@code Rejected}; and drives the 0.3 facade: {@code startAsync},
 * {@code trustManager}, {@code trustManager(d)}, {@code sslContext}, {@code readyFuture}, {@code syncBlocking},
 * {@code addListener} and {@code counters()}. Every preset passes {@code validate(ENFORCE)} with no {@code ERROR} on the live builder, and the
 * {@code @JvmSynthetic} members stay out of Java's reach.
 */
public final class JavaConsumer {
    private JavaConsumer() {}

    /** The host the policy's lambda exempts from {@code NO_ISSUER}. */
    private static final String EXEMPT_HOST = "exempt.revokt.test";

    /** A self-signed P-256 certificate no trust store holds, so the walker finds no path: {@code NO_ISSUER}. */
    private static final String UNANCHORED_PEM =
            "-----BEGIN CERTIFICATE-----\n"
                    + "MIIBkjCCATmgAwIBAgIURu7h0C9pHkuH6kvTchoiJ2pFxcwwCgYIKoZIzj0EAwIw\n"
                    + "HzEdMBsGA1UEAwwUY29uc3VtZXIucmV2b2t0LnRlc3QwHhcNMjYxMjAzMDE1NzUx\n"
                    + "WhcNNDYxMTI4MDE1NzUxWjAfMR0wGwYDVQQDDBRjb25zdW1lci5yZXZva3QudGVz\n"
                    + "dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIEn2+w3eYCDAGoApUfPvsenx7dM\n"
                    + "UIik2fjRJHY9QhOUuLt0xMEqihhOkZYCaKmvl8PJlqothLgpybnv9RpXIO2jUzBR\n"
                    + "MB0GA1UdDgQWBBTEg3IIT5X0WQNrdUING6vsKyVbgTAPBgNVHRMBAf8EBTADAQH/\n"
                    + "MB8GA1UdEQQYMBaCFGNvbnN1bWVyLnJldm9rdC50ZXN0MAoGCCqGSM49BAMCA0cA\n"
                    + "MEQCICl04xfjbNdDXDqaiQKKT/VSS7GEhQi8WEcT+f5jQ4hCAiBAmfITNKZBS554\n"
                    + "0pQCYuBzMSMe6Tj2sLFuOWRkKCqJ1A==\n"
                    + "-----END CERTIFICATE-----\n";

    public static void main(String[] args) throws Exception {
        if (RevoktLimits.MAX_FILTER_BYTES != 16L << 20) {
            throw new IllegalStateException("MAX_FILTER_BYTES is not readable from Java as a static field");
        }
        if (Outcome.valueOf("REJECT") != Outcome.REJECT) {
            throw new IllegalStateException("Outcome is not a plain enum from Java");
        }
        everyPresetValidates();
        facade();
        checkedExceptions();
        synthetic();
        System.out.println("java-consumer: ok");
    }

    /** {@code Rule} model [0.3]: every preset passes {@code validate(ENFORCE)} with no {@code ERROR}, live builder. */
    private static void everyPresetValidates() {
        for (RevoktPolicy preset : Arrays.asList(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            // A seed and Mozilla's source, as a deployment configures them; validate() does no I/O, so nothing opens.
            Revokt revokt =
                    Revokt.builder()
                            .channel(CrliteChannel.COMPAT)
                            .seed(SeedSource.fromResource("/revokt/consumer/absent-seed.zip"))
                            .remoteSettings(MozillaRemoteSettings.DEFAULT)
                            .policy(preset)
                            .build();
            try (revokt) {
                for (PolicyDiagnostic d : revokt.validate(Enforcement.ENFORCE)) {
                    if (d.getSeverity() == Severity.ERROR) {
                        throw new IllegalStateException(preset + " fails validate(ENFORCE): " + d);
                    }
                }
                revokt.validateOrThrow(Enforcement.ENFORCE);
            }
        }
    }

    /**
     * STRICT without a required dataset rejects {@code NO_ISSUER}; the lambda exempts it for one host. A
     * {@code RevoktListener} with only {@code onVerdict} sees each verdict, and {@code counters()} counts them.
     */
    private static void facade() throws Exception {
        Exemption onlyExemptHost = (ExemptionContext context) -> EXEMPT_HOST.equals(context.getHost());
        RevoktPolicy policy =
                RevoktPolicy.STRICT.newBuilder()
                        .requiredDatasets(Collections.emptySet())
                        .staleness(Dataset.CRLITE, Staleness.of(Duration.ofDays(3), Duration.ofDays(10)))
                        .fireStaleAfter(Dataset.CRLITE, Duration.ofDays(7))
                        .exempt(Rule.NO_ISSUER, onlyExemptHost)
                        .build();
        Staleness staleness = policy.staleness(Dataset.CRLITE);
        if (!Duration.ofDays(3).equals(staleness.staleAfter())
                || !Duration.ofDays(7).equals(staleness.fireStaleAfter())) {
            throw new IllegalStateException("staleness or fireStaleAfter did not take: " + staleness);
        }

        LinkedBlockingQueue<RevoktEvent> events = new LinkedBlockingQueue<>();
        // onStateChanged has a default body, so the listener is a functional interface from Java.
        RevoktListener listener = events::add;
        ExecutorService listenerExecutor = Executors.newSingleThreadExecutor();
        List<X509Certificate> chain = Collections.singletonList(certificate(UNANCHORED_PEM));
        AcceptingDelegate delegate = new AcceptingDelegate(platformDefault());

        try (Revokt revokt =
                Revokt.builder()
                        .seed(SeedSource.none())
                        .policy(policy)
                        .enforcement(Enforcement.ENFORCE)
                        .initialDataWait(Duration.ofSeconds(1))
                        .build()) {
            revokt.addListener(listener, listenerExecutor);
            // start() on revokt's own thread; the future fails with what start() throws.
            revokt.startAsync().get(30, TimeUnit.SECONDS);
            revokt.readyFuture().get(30, TimeUnit.SECONDS);

            RevoktTrustManager defaultManager = revokt.getTrustManager();
            if (defaultManager != revokt.getTrustManager()) {
                throw new IllegalStateException("trustManager is not memoised");
            }
            RevoktTrustManager forDelegate = revokt.trustManager(delegate);
            if (forDelegate == defaultManager || forDelegate != revokt.trustManager(delegate)) {
                throw new IllegalStateException("trustManager(d) is not one instance per delegate");
            }
            forDelegate.readyFuture().get(30, TimeUnit.SECONDS);
            SSLContext context = revokt.sslContext();
            SSLContext overDelegate = revokt.sslContext(delegate);
            if (context.getSocketFactory() == null || overDelegate.getSocketFactory() == null) {
                throw new IllegalStateException("sslContext() has no socket factory");
            }

            // The delegate (flow step 1) accepts the chain; revokt finds no path to an anchor: NO_ISSUER.
            Verdict rejected = revokt.evaluate(chain, "consumer.revokt.test", delegate);
            if (!(rejected instanceof Verdict.Rejected)) {
                throw new IllegalStateException("STRICT accepted a chain with no path: " + rejected);
            }
            Rule rule = rejected.getRejectingRule();
            if (rule != Rule.NO_ISSUER) {
                throw new IllegalStateException("Rejected.getRejectingRule() is not NO_ISSUER from Java: " + rule);
            }
            Verdict exempted = revokt.evaluate(chain, EXEMPT_HOST, delegate);
            if (!(exempted instanceof Verdict.Accepted) || exempted.getRejectingRule() != null) {
                throw new IllegalStateException("the lambda exemption did not apply: " + exempted);
            }
            boolean sawExempted = false;
            for (Finding finding : exempted.getFindings()) {
                sawExempted |= finding instanceof Finding.Exempted;
            }
            if (!sawExempted) {
                throw new IllegalStateException("no Finding.Exempted on the exempted verdict: " + exempted);
            }

            RevoktEvent first = events.poll(30, TimeUnit.SECONDS);
            RevoktEvent second = events.poll(30, TimeUnit.SECONDS);
            if (first == null || second == null) {
                throw new IllegalStateException("onVerdict did not see both verdicts: " + first + ", " + second);
            }
            if (!first.getVerdict().equals(rejected) || first.getEnforcement() != Enforcement.ENFORCE) {
                throw new IllegalStateException("the first event is not the enforced rejection: " + first);
            }

            RevoktCounters counters = revokt.counters();
            if (counters.getRejects().get(Rule.NO_ISSUER) != 1L || counters.getExempted().get(Rule.NO_ISSUER) != 1L) {
                throw new IllegalStateException("counters() does not count the two verdicts: " + counters);
            }
            if (forDelegate.status().getAnchorCount() == 0) {
                throw new IllegalStateException("trustManager(d) holds no anchors");
            }

            // No fetching source: sync() re-checks the seed source, and the call completes with a result.
            SyncResult sync = revokt.syncBlocking();
            if (sync.getOutcome() == null) {
                throw new IllegalStateException("syncBlocking() returned no outcome");
            }
        } finally {
            listenerExecutor.shutdown();
        }
    }

    /**
     * The checked exceptions (spec §4 "Public type rule"): a Java fetcher and seed opener throw {@code IOException}, and
     * a caller of revokt's trust manager catches {@code CertificateException}.
     */
    private static void checkedExceptions() {
        HttpFetcher fetcher = new ThrowingFetcher();
        SeedOpener opener = new ThrowingOpener();
        try (Revokt revokt =
                Revokt.builder()
                        .channel(CrliteChannel.COMPAT)
                        .http(fetcher)
                        .seed(SeedSource.of(opener))
                        .build()) {
            RevoktTrustManager manager = revokt.getTrustManager();
            boolean rejected = false;
            try {
                X509Certificate[] chain = {certificate(UNANCHORED_PEM)};
                manager.checkServerTrusted(chain, "UNKNOWN");
            } catch (CertificateException e) {
                rejected = true;
            }
            if (!rejected) {
                throw new IllegalStateException("the platform accepted a chain with no anchor");
            }
        }
    }

    private static final class ThrowingFetcher implements HttpFetcher {
        @Override
        public FetchResponse fetch(FetchRequest request) throws IOException {
            throw new IOException("refused");
        }
    }

    private static final class ThrowingOpener implements SeedOpener {
        @Override
        public InputStream open() throws IOException {
            throw new IOException("refused");
        }
    }

    /** The {@code @JvmSynthetic} members (spec §4) are synthetic in the bytecode, so Java cannot name them. */
    private static void synthetic() {
        for (String name : Arrays.asList("awaitReady", "sync", "resetStoredData")) {
            boolean found = false;
            for (Method m : Revokt.class.getDeclaredMethods()) {
                if (m.getName().equals(name)) {
                    found = true;
                    if (!m.isSynthetic()) {
                        throw new IllegalStateException("Revokt." + name + " is visible to Java");
                    }
                }
            }
            if (!found) {
                throw new IllegalStateException("Revokt." + name + " is missing");
            }
        }
        List<String> blocks = Arrays.asList("sources", "limits", "caches");
        for (Method m : Revokt.Builder.class.getDeclaredMethods()) {
            if (blocks.contains(m.getName()) && !m.isSynthetic()) {
                throw new IllegalStateException("Revokt.Builder." + m.getName() + " is visible to Java");
            }
        }
    }

    private static X509Certificate certificate(String pem) throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        byte[] bytes = pem.getBytes(StandardCharsets.US_ASCII);
        return (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(bytes));
    }

    private static X509ExtendedTrustManager platformDefault() throws Exception {
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init((KeyStore) null);
        for (TrustManager manager : factory.getTrustManagers()) {
            if (manager instanceof X509ExtendedTrustManager) {
                return (X509ExtendedTrustManager) manager;
            }
        }
        throw new IllegalStateException("no X509ExtendedTrustManager on this platform");
    }

    /** A consumer's own delegate: the platform's anchors, and every server chain accepted at flow step 1. */
    private static final class AcceptingDelegate extends X509ExtendedTrustManager {
        private final X509TrustManager platform;

        AcceptingDelegate(X509TrustManager platform) {
            this.platform = platform;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {}

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            platform.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            platform.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            platform.checkClientTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return platform.getAcceptedIssuers();
        }
    }
}
