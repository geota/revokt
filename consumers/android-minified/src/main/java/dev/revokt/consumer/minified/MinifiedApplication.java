// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
package dev.revokt.consumer.minified;

import android.app.Application;
import dev.revokt.MozillaRemoteSettings;
import dev.revokt.SeedSource;
import dev.revokt.android.AndroidStorage;
import dev.revokt.android.RevoktAndroid;
import dev.revokt.android.work.RevoktWork;
import dev.revokt.jsse.Revokt;
import java.util.concurrent.CountDownLatch;

/**
 * MinifiedConsumerTest's app (#389): one instance on the Android defaults an app gets by leaving them unset, so
 * revokt-jsse finds `AndroidPlatformTrust`, `RevoktAndroid.logger()` and the default `http` by name in the minified
 * build, as a real app does. Nothing is fetched: no seed, and a Remote Settings source no fetch reaches (`127.0.0.1:9`,
 * refused at once). It registers the §5.2 lifecycle observer and installs the periodic sync, and it is the
 * `Revokt.Provider` both call.
 */
public final class MinifiedApplication extends Application implements Revokt.Provider {
    /** The thread `RevoktLifecycleObserver` runs its foreground work on (revokt-android). */
    static final String OBSERVER_THREAD = "revokt-observer";

    static volatile MinifiedApplication instance;

    /** Counted down by the first call from the observer's thread: the process's `onStart` reached the provider. */
    final CountDownLatch observerCalled = new CountDownLatch(1);

    private Revokt revokt;

    @Override
    public void onCreate() {
        super.onCreate();
        revokt =
                Revokt.builder()
                        .seed(SeedSource.none())
                        .remoteSettings(
                                MozillaRemoteSettings.DEFAULT.newBuilder().baseUrl("https://127.0.0.1:9/v1").build())
                        .storage(AndroidStorage.noBackup(this, "revokt"))
                        .build();
        instance = this;
        RevoktAndroid.observeLifecycle(this);
        RevoktWork.install(this, this);
    }

    @Override
    public Revokt revokt() {
        if (OBSERVER_THREAD.equals(Thread.currentThread().getName())) observerCalled.countDown();
        return revokt;
    }
}
