// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
package dev.revokt.consumer.minified;

import android.app.Application;
import dev.revokt.RevoktPolicy;
import dev.revokt.SeedSource;
import dev.revokt.android.AndroidStorage;
import dev.revokt.android.RevoktAndroid;
import dev.revokt.android.work.RevoktWork;
import dev.revokt.jsse.Revokt;
import java.util.Collections;
import java.util.concurrent.CountDownLatch;

/**
 * MinifiedConsumerTest's app (#389): one instance on the Android defaults an app gets by leaving them unset, so
 * revokt-jsse finds `AndroidPlatformTrust`, `RevoktAndroid.logger()` and the default `http` by name in the minified
 * build, as a real app does. It has no CRLite source (no seed, no Remote Settings source), so nothing is fetched, and
 * its policy requires no dataset, so NO_DATA never fires. It registers the §5.2 lifecycle observer and installs the
 * periodic sync, and it is the `Revokt.Provider` both call.
 */
public final class MinifiedApplication extends Application implements Revokt.Provider {
    /** The thread `RevoktLifecycleObserver` runs its foreground work on (revokt-android). */
    static final String OBSERVER_THREAD = "revokt-observer";

    static volatile MinifiedApplication instance;

    /** Counted down by the first call from the observer's thread: the process's `onStart` reached the provider. */
    final CountDownLatch observerCalled = new CountDownLatch(1);

    private Revokt revokt;

    /**
     * Why the instance could not be built, or null. A real app would crash here; this one records it, so the process
     * survives and every test reports it, while the by-name checks still name the member that is missing.
     */
    private RuntimeException buildFailure;

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        try {
            revokt =
                    Revokt.builder()
                            .seed(SeedSource.none())
                            // No data will come, so none is required: NO_DATA never fires (spec §4 requiredDatasets).
                            .policy(RevoktPolicy.DEFAULT.newBuilder().requiredDatasets(Collections.emptySet()).build())
                            .storage(AndroidStorage.noBackup(this, "revokt"))
                            .build();
        } catch (RuntimeException e) {
            buildFailure = e;
            return;
        }
        RevoktAndroid.observeLifecycle(this);
        RevoktWork.install(this, this);
    }

    @Override
    public Revokt revokt() {
        if (OBSERVER_THREAD.equals(Thread.currentThread().getName())) observerCalled.countDown();
        if (buildFailure != null) {
            throw new IllegalStateException("the app's instance failed to build: " + buildFailure, buildFailure);
        }
        return revokt;
    }
}
