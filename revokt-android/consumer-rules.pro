# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# revokt-android's consumer R8 rules (docs/spec/android.md "Consumer R8 rules"), shipped in the AAR. The keep for the
# lifecycle observer, and -dontwarn androidx.lifecycle.**, arrive with that class.

# revokt-jsse detects AndroidPlatformTrust by name and creates it through its no-argument constructor (spec §4).
-keep class dev.revokt.android.AndroidPlatformTrust {
    public <init>();
}

# X509TrustManagerExtensions finds these two by reflection (android.md "RevoktTrustManager on Android").
-keep class dev.revokt.jsse.RevoktTrustManager {
    public java.util.List checkServerTrusted(java.security.cert.X509Certificate[], java.lang.String, java.lang.String);
    public boolean isSameTrustConfiguration(java.lang.String, java.lang.String);
}

# revokt-jsse's builder finds the default logger by name (spec §3 RevoktLogger).
-keep class dev.revokt.android.RevoktAndroid {
    public static dev.revokt.RevoktLogger logger();
}

# revokt-jsse's builder creates the default http by name (spec §4 http): OkHttpFetcher over a fresh OkHttpClient() where
# revokt-okhttp resolves, else AndroidHttpFetcher. A keep for a class the app does not have is ignored.
-keep class dev.revokt.android.AndroidHttpFetcher {
    public <init>();
}
-keep class dev.revokt.okhttp.OkHttpFetcher {
    public <init>(okhttp3.OkHttpClient);
}
-keep class okhttp3.OkHttpClient {
    public <init>();
}
