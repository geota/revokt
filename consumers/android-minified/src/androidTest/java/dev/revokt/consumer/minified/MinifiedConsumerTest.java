// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
package dev.revokt.consumer.minified;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.content.res.Resources;
import androidx.test.platform.app.InstrumentationRegistry;
import dev.revokt.consumer.minified.test.R;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.Timeout;

/**
 * `MinifiedConsumerTest` of test-plan.md [emulator; a minified release build with the shipped consumer rules] (spec §3,
 * android.md "Consumer R8 rules", #389): the app under test is R8-minified with the rules the artifacts ship and only
 * its own MinifiedProbe kept, and every revokt name below reaches the app as a string R8 never saw. An obfuscated or
 * removed member fails silently in a real app (spec §3: the worker "at every period"); here it fails the test, naming
 * it.
 */
public class MinifiedConsumerTest {
    @Rule public final Timeout timeout = Timeout.seconds(120);

    /** Each member a shipped consumer rule keeps, by its original name (revokt-android's and revokt-android-work's). */
    @Test
    public void everyKeptMemberResolvesByItsOriginalName() {
        List<String> missing = new ArrayList<>();
        // revokt-jsse detects AndroidPlatformTrust by name and creates it through its no-argument constructor.
        add(missing, MinifiedProbe.constructor("dev.revokt.android.AndroidPlatformTrust"));
        // X509TrustManagerExtensions finds these two by reflection.
        add(
                missing,
                MinifiedProbe.method(
                        "dev.revokt.jsse.RevoktTrustManager",
                        "checkServerTrusted",
                        "java.security.cert.X509Certificate[]",
                        "java.lang.String",
                        "java.lang.String"));
        add(
                missing,
                MinifiedProbe.method(
                        "dev.revokt.jsse.RevoktTrustManager",
                        "isSameTrustConfiguration",
                        "java.lang.String",
                        "java.lang.String"));
        // WorkManager instantiates the worker by its persisted name through this constructor.
        add(
                missing,
                MinifiedProbe.constructor(
                        "dev.revokt.android.work.RevoktSyncWorker",
                        "android.content.Context",
                        "androidx.work.WorkerParameters"));
        // revokt-jsse's builder finds the default logger and the default `http` by name.
        add(missing, MinifiedProbe.staticMethod("dev.revokt.android.RevoktAndroid", "logger"));
        add(missing, MinifiedProbe.constructor("dev.revokt.android.AndroidHttpFetcher"));
        add(missing, MinifiedProbe.constructor("dev.revokt.okhttp.OkHttpFetcher", "okhttp3.OkHttpClient"));
        add(missing, MinifiedProbe.constructor("okhttp3.OkHttpClient"));
        // The lifecycle observer, live here since the app calls observeLifecycle with lifecycle-process present.
        add(
                missing,
                MinifiedProbe.method(
                        "dev.revokt.android.RevoktLifecycleObserver", "onStart", "androidx.lifecycle.LifecycleOwner"));
        assertTrue("not kept under the original name in the minified build: " + missing, missing.isEmpty());
    }

    /**
     * One handshake to a loopback server under the build's test CA, which the app's network security config trusts,
     * through the app's instance: accepted on the platform's chain (no data, so nothing rejects), and the same chain
     * through `X509TrustManagerExtensions` over revokt's trust manager.
     */
    @Test
    public void oneHandshakeThroughRevoktIsAcceptedOnThePlatformChain() throws Exception {
        try (LoopbackTlsServer server = new LoopbackTlsServer()) {
            assertEquals("Accepted FOUND PLATFORM 2", MinifiedProbe.handshake(server.port()));
        }
    }

    /**
     * Spec §3 "an obfuscated worker fails silently": the periodic work `RevoktWork.install` enqueued carries the
     * worker's original name, which WorkManager persists, and WorkManager instantiates the worker from that name: a run
     * ends as a retry or a success after one attempt, never `FAILED` with none.
     */
    @Test
    public void workManagerInstantiatesTheSyncWorkerByItsOriginalName() throws Exception {
        String worker = "dev.revokt.android.work.RevoktSyncWorker";
        List<String> tags = MinifiedProbe.periodicWorkTags();
        assertTrue("the periodic work is not tagged " + worker + ": " + tags, tags.contains(worker));
        String run = MinifiedProbe.runWorker(worker);
        assertTrue(
                "WorkManager did not run " + worker + " (state, attempts): " + run,
                run.equals("ENQUEUED 1") || run.equals("SUCCEEDED 1"));
    }

    /**
     * #385's deferred row: revokt-android's `Class.forName` guard names `ProcessLifecycleOwner`, which R8 renames along
     * with the string, so the observer registered and the process's `onStart` (an activity starting) reaches the
     * provider on the observer's thread.
     */
    @Test
    public void theProcessOnStartReachesTheProviderThroughTheObserver() throws Exception {
        Instrumentation instrumentation = InstrumentationRegistry.getInstrumentation();
        Intent intent =
                new Intent(Intent.ACTION_MAIN)
                        .setClassName(instrumentation.getTargetContext(), "dev.revokt.consumer.minified.ProbeActivity")
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        Activity activity = instrumentation.startActivitySync(intent);
        try {
            assertTrue("the observer never called the provider after onStart", MinifiedProbe.awaitObserverCall());
        } finally {
            activity.finish();
        }
    }

    private static void add(List<String> missing, String problem) {
        if (problem != null) missing.add(problem);
    }

    /** A loopback TLS server on the platform's provider presenting the build's leaf and CA to one client at a time. */
    private static final class LoopbackTlsServer implements AutoCloseable {
        private static final char[] PASSWORD = "revokt".toCharArray();

        private final SSLServerSocket server;
        private final Thread acceptor;

        LoopbackTlsServer() throws Exception {
            Resources resources = InstrumentationRegistry.getInstrumentation().getContext().getResources();
            CertificateFactory x509 = CertificateFactory.getInstance("X.509");
            Certificate leaf = read(resources, R.raw.minified_leaf, x509);
            Certificate ca = read(resources, R.raw.minified_test_ca, x509);
            PrivateKey key;
            try (InputStream in = resources.openRawResource(R.raw.minified_leaf_key)) {
                key = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(readAll(in)));
            }
            KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
            store.load(null, null);
            store.setKeyEntry("leaf", key, PASSWORD, new Certificate[] {leaf, ca});
            KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keys.init(store, PASSWORD);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keys.getKeyManagers(), null, null);
            InetAddress loopback = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
            server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0, 50, loopback);
            acceptor = new Thread(this::serve, "minified-tls-server");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        int port() {
            return server.getLocalPort();
        }

        private void serve() {
            while (!server.isClosed()) {
                try (SSLSocket socket = (SSLSocket) server.accept()) {
                    socket.setSoTimeout(30_000);
                    socket.startHandshake();
                } catch (IOException e) {
                    // The client hung up, or the server closed: nothing to answer.
                }
            }
        }

        @Override
        public void close() throws IOException {
            server.close();
        }

        private static Certificate read(Resources resources, int id, CertificateFactory x509) throws Exception {
            try (InputStream in = resources.openRawResource(id)) {
                return x509.generateCertificate(in);
            }
        }

        private static byte[] readAll(InputStream in) throws IOException {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            for (int n; (n = in.read(buffer)) >= 0; ) out.write(buffer, 0, n);
            return out.toByteArray();
        }
    }
}
