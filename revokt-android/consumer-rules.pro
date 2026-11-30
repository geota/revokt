# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# revokt-android's consumer R8 rules (docs/spec/android.md "Consumer R8 rules"), shipped in the AAR. The keeps for
# AndroidPlatformTrust, RevoktTrustManager's two methods, RevoktAndroid.logger() and the lifecycle observer, and
# -dontwarn androidx.lifecycle.**, arrive with those classes.
