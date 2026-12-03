# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# revokt-android-work's consumer R8 rules (spec §3, revokt-android-work), shipped in the AAR.

# WorkManager persists the worker's class name and instantiates it by that name through its (Context, WorkerParameters)
# constructor: an obfuscated or removed class fails silently at every period.
-keep class dev.revokt.android.work.RevoktSyncWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}
