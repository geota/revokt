# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# revokt-android's consumer R8 rules (docs/spec/android.md "Consumer R8 rules"), shipped in the AAR. The keeps for
# RevoktAndroid.logger() and the lifecycle observer, and -dontwarn androidx.lifecycle.**, arrive with those classes.

# revokt-jsse detects AndroidPlatformTrust by name and creates it through its no-argument constructor (spec §4).
-keep class dev.revokt.android.AndroidPlatformTrust {
    public <init>();
}

# X509TrustManagerExtensions finds these two by reflection (android.md "RevoktTrustManager on Android").
-keep class dev.revokt.jsse.RevoktTrustManager {
    public java.util.List checkServerTrusted(java.security.cert.X509Certificate[], java.lang.String, java.lang.String);
    public boolean isSameTrustConfiguration(java.lang.String, java.lang.String);
}
