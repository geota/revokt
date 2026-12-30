// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
package dev.revokt.consumer.minified;

import android.content.Context;
import android.net.http.X509TrustManagerExtensions;
import androidx.lifecycle.LifecycleOwner;
import androidx.work.Data;
import androidx.work.ListenableWorker;
import androidx.work.OneTimeWorkRequest;
import androidx.work.WorkInfo;
import androidx.work.WorkManager;
import androidx.work.WorkerParameters;
import dev.revokt.RevoktEvent;
import dev.revokt.RevoktListener;
import dev.revokt.RevoktState;
import dev.revokt.Verdict;
import dev.revokt.jsse.Revokt;
import java.lang.reflect.Array;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * MinifiedConsumerTest's one entry point into the minified app (#389), the only class the app's own rules keep. The
 * test names every revokt class and member as a string argument, which R8 never sees, so a name resolves here only if
 * the shipped consumer rules kept it. The rest runs the app's own minified code: a handshake through revokt, the sync
 * worker through WorkManager, and the lifecycle observer's call to the provider. Each method returns what it saw as
 * text, and the test asserts on it.
 */
public final class MinifiedProbe {
    /**
     * The input data key the worker reads its provider's name from, persisted by WorkManager (spec §3, fixed from 0.3).
     */
    private static final String KEY_NAME = "dev.revokt.sync.name";

    /**
     * The unique work `RevoktWork.install(context, provider)` enqueues under the default name (spec §3, fixed from
     * 0.3).
     */
    private static final String UNIQUE_WORK = "dev.revokt.sync.default";

    /**
     * Parameter types R8 may rename, so the test cannot name them: each by its class literal, which R8 rewrites.
     * Platform and JDK types, and the kept `okhttp3.OkHttpClient`, resolve by name.
     */
    private static final Map<String, Class<?>> LIBRARY_TYPES = new HashMap<>();

    static {
        LIBRARY_TYPES.put("androidx.work.WorkerParameters", WorkerParameters.class);
        LIBRARY_TYPES.put("androidx.lifecycle.LifecycleOwner", LifecycleOwner.class);
    }

    private static final long WAIT_MILLIS = 30_000;

    private MinifiedProbe() {}

    /**
     * Null when {@code className} has a public constructor of {@code parameterTypes}, else what failed, naming the
     * member.
     */
    public static String constructor(String className, String... parameterTypes) {
        String member = className + "(" + String.join(", ", parameterTypes) + ")";
        try {
            Class.forName(className, false, loader()).getConstructor(types(parameterTypes));
            return null;
        } catch (ReflectiveOperationException | LinkageError e) {
            return member + ": " + e;
        }
    }

    /**
     * Null when {@code className} has a public instance method {@code name} of {@code parameterTypes}, else why not.
     */
    public static String method(String className, String name, String... parameterTypes) {
        return method(false, className, name, parameterTypes);
    }

    /** Null when {@code className} has a public static method {@code name} of {@code parameterTypes}, else why not. */
    public static String staticMethod(String className, String name, String... parameterTypes) {
        return method(true, className, name, parameterTypes);
    }

    private static String method(boolean isStatic, String className, String name, String... parameterTypes) {
        String member = className + "." + name + "(" + String.join(", ", parameterTypes) + ")";
        try {
            Method m = Class.forName(className, false, loader()).getMethod(name, types(parameterTypes));
            if (Modifier.isStatic(m.getModifiers()) != isStatic) {
                return member + ": " + (isStatic ? "not static" : "static");
            }
            return null;
        } catch (ReflectiveOperationException | LinkageError e) {
            return member + ": " + e;
        }
    }

    /**
     * One TLS handshake to the loopback server on {@code port} through the app's instance and the default delegate (the
     * network security config's, which trusts the build's test CA), then `X509TrustManagerExtensions` over the same
     * trust manager, which finds revokt's 3-argument `checkServerTrusted` by reflection. Returns the handshake's
     * verdict, its path status and chain source, and the extensions' chain length: `Accepted FOUND PLATFORM 2` when
     * every step holds.
     */
    public static String handshake(int port) throws Exception {
        Revokt revokt = app().revokt();
        revokt.start();
        BlockingQueue<RevoktEvent> events = new LinkedBlockingQueue<>();
        RevoktListener listener =
                new RevoktListener() {
                    @Override
                    public void onVerdict(RevoktEvent event) {
                        events.add(event);
                    }

                    @Override
                    public void onStateChanged(RevoktState state) {}
                };
        ExecutorService executor = Executors.newSingleThreadExecutor();
        revokt.addListener(listener, executor);
        try {
            X509TrustManager trustManager = revokt.getTrustManager();
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[] {trustManager}, null);
            Certificate[] presented;
            InetAddress loopback = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
            try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(loopback, port)) {
                socket.setSoTimeout((int) WAIT_MILLIS);
                socket.startHandshake();
                presented = socket.getSession().getPeerCertificates();
            }
            RevoktEvent event = events.poll(WAIT_MILLIS, TimeUnit.MILLISECONDS);
            if (event == null) return "no verdict event in " + WAIT_MILLIS + " ms";
            Verdict verdict = event.getVerdict();
            X509Certificate[] chain = Arrays.copyOf(presented, presented.length, X509Certificate[].class);
            List<X509Certificate> verified =
                    new X509TrustManagerExtensions(trustManager).checkServerTrusted(chain, "ECDHE_ECDSA", "127.0.0.1");
            String outcome = verdict instanceof Verdict.Accepted ? "Accepted" : "Rejected(" + verdict.getRejectingRule() + ")";
            return outcome + " " + verdict.getPath().getStatus() + " " + verdict.getPath().getSource() + " "
                    + verified.size();
        } finally {
            revokt.removeListener(listener);
            executor.shutdown();
        }
    }

    /**
     * The tags of the periodic work `RevoktWork.install` enqueued: WorkManager tags a request with its worker's name.
     */
    public static List<String> periodicWorkTags() throws Exception {
        List<String> tags = new ArrayList<>();
        for (WorkInfo info : workManager().getWorkInfosForUniqueWork(UNIQUE_WORK).get()) tags.addAll(info.getTags());
        return tags;
    }

    /**
     * Enqueues one run of the worker named {@code className} for the app's provider, as the periodic work runs it, so
     * WorkManager persists that name and instantiates the worker from it; returns the work's state and run attempt
     * count once a run has ended, or as they stand after the wait. The app has no fetching source, so a run the
     * worker completes is `SUCCEEDED` after one attempt (the gated sync is `SKIPPED`); a worker WorkManager cannot
     * create, or one that fails, is `FAILED`.
     */
    public static String runWorker(String className) throws Exception {
        Class<? extends ListenableWorker> worker =
                Class.forName(className, false, loader()).asSubclass(ListenableWorker.class);
        OneTimeWorkRequest request =
                new OneTimeWorkRequest.Builder(worker)
                        .setInputData(new Data.Builder().putString(KEY_NAME, "default").build())
                        .build();
        UUID id = request.getId();
        WorkManager workManager = workManager();
        workManager.enqueue(request).getResult().get();
        try {
            long deadline = System.currentTimeMillis() + WAIT_MILLIS;
            WorkInfo info = workManager.getWorkInfoById(id).get();
            while (System.currentTimeMillis() < deadline
                    && info != null
                    && !info.getState().isFinished()
                    && (info.getRunAttemptCount() == 0 || info.getState() == WorkInfo.State.RUNNING)) {
                Thread.sleep(200);
                info = workManager.getWorkInfoById(id).get();
            }
            return info == null ? "no work " + id : info.getState() + " " + info.getRunAttemptCount();
        } finally {
            workManager.cancelWorkById(id);
        }
    }

    /** Whether the lifecycle observer called the provider from its thread within the wait (the process's `onStart`). */
    public static boolean awaitObserverCall() throws InterruptedException {
        return app().observerCalled.await(WAIT_MILLIS, TimeUnit.MILLISECONDS);
    }

    private static Class<?>[] types(String... names) throws ClassNotFoundException {
        Class<?>[] types = new Class<?>[names.length];
        for (int i = 0; i < names.length; i++) types[i] = type(names[i]);
        return types;
    }

    private static Class<?> type(String name) throws ClassNotFoundException {
        if (name.endsWith("[]")) return Array.newInstance(type(name.substring(0, name.length() - 2)), 0).getClass();
        Class<?> library = LIBRARY_TYPES.get(name);
        return library != null ? library : Class.forName(name, false, loader());
    }

    private static MinifiedApplication app() {
        MinifiedApplication app = MinifiedApplication.instance;
        if (app == null) throw new IllegalStateException("MinifiedApplication.onCreate has not run");
        return app;
    }

    private static ClassLoader loader() {
        return app().getClassLoader();
    }

    private static WorkManager workManager() {
        Context context = app();
        return WorkManager.getInstance(context);
    }
}
