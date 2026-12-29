// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
package dev.revokt.consumer.android;

import android.app.Application;
import dev.revokt.CompiledExemption;
import dev.revokt.DistrustCondition;
import dev.revokt.SeedSource;
import dev.revokt.android.AndroidHttpFetcher;
import dev.revokt.android.AndroidPlatformTrust;
import dev.revokt.android.AndroidStorage;
import dev.revokt.android.RevoktAndroid;
import dev.revokt.android.work.RevoktWork;
import dev.revokt.jsse.Revokt;
import dev.revokt.ktor.KtorHttpFetcher;
import dev.revokt.ktor.android.RevoktKtorAndroid;
import dev.revokt.ktor.okhttp.RevoktKtorOkHttp;
import dev.revokt.okhttp.OkHttpFetcher;
import dev.revokt.okhttp.RevoktOkHttp;
import io.ktor.client.HttpClient;
import io.ktor.client.HttpClientConfig;
import io.ktor.client.HttpClientKt;
import io.ktor.client.engine.android.Android;
import io.ktor.client.engine.android.AndroidEngineConfig;
import io.ktor.client.engine.okhttp.OkHttpConfig;
import java.util.concurrent.TimeUnit;
import kotlin.Unit;
import okhttp3.OkHttpClient;

/**
 * An app on the Android floor (spec §11, Appendix A) that calls into every published artifact an Android app uses, so
 * the release build's R8 links each call against the artifacts and the platform at minSdk 28, and lint's NewApi check
 * (fatal) reads each call. The fixture builds the app; nothing runs it.
 */
public final class ConsumerApplication extends Application implements Revokt.Provider {
    /** A distrust condition as an app holds it (spec §4.1): pasted from the unit test that compiles it. */
    static final String CONDITION_JSON =
            "{\"conditionFormat\":1,\"facts\":1,"
                    + "\"expression\":\"cert.isIssuer && !(cert.key in [\\\"RSA\\\", \\\"EC_P384\\\", \\\"ML_DSA\\\"])\","
                    + "\"axes\":{\"cert.key\":[[\"RSA\",\"EC_P384\",\"ML_DSA\"]],\"cert.isIssuer\":[false,true]},"
                    + "\"distrusts\":\"1\"}";

    /** An exemption as an app holds it (spec §4.3), from the same test. */
    static final String EXEMPTION_JSON =
            "{\"exemptionFormat\":1,\"facts\":1,"
                    + "\"expression\":\"path.platformOnly && dnsWithin(host.dns, \\\"corp.example\\\")\","
                    + "\"axes\":{\"host.dns\":[[\"*.corp.example\"]],\"path.platformOnly\":[false,true]},"
                    + "\"exempts\":\"4\"}";

    private Revokt revokt;

    @Override
    public void onCreate() {
        super.onCreate();
        // revokt-jsse, revokt-engine and revokt-android: the Android defaults, spelled out.
        revokt =
                Revokt.builder()
                        .seed(SeedSource.none())
                        .platformTrust(new AndroidPlatformTrust())
                        .storage(AndroidStorage.noBackup(this, "revokt"))
                        .http(new AndroidHttpFetcher())
                        .logger(RevoktAndroid.logger())
                        .build();
        RevoktAndroid.observeLifecycle(this);
        // The §4 futures at minSdk 28: only the API-24 CompletableFuture surface, which lint's NewApi accepts.
        revokt.readyFuture().thenAccept(ignored -> {});

        // revokt-android-work: the periodic sync.
        RevoktWork.install(this, this);

        // revokt-okhttp: the binding and the fetcher.
        OkHttpClient okHttp =
                RevoktOkHttp.install(new OkHttpClient.Builder().callTimeout(30, TimeUnit.SECONDS), revokt).build();
        new OkHttpFetcher(okHttp);

        // revokt-ktor-core, revokt-ktor-android and revokt-ktor-okhttp: the fetcher and both Android engines' adapters.
        HttpClient ktor =
                HttpClientKt.HttpClient(
                        Android.INSTANCE,
                        (HttpClientConfig<AndroidEngineConfig> config) -> {
                            RevoktKtorAndroid.revokt(config, revokt, null);
                            return Unit.INSTANCE;
                        });
        new KtorHttpFetcher(ktor);
        RevoktKtorOkHttp.revokt(new HttpClientConfig<OkHttpConfig>(), revokt, null);

        // revokt-engine reads a compiled condition and a compiled exemption with no CEL in the app.
        DistrustCondition.parse(CONDITION_JSON);
        CompiledExemption.parse(EXEMPTION_JSON);
    }

    @Override
    public Revokt revokt() {
        return revokt;
    }
}
