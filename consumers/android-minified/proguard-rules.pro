# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The app's own rules (#389): MinifiedProbe, the instrumented test's one entry point into the minified app, and below
# the classes androidx.test's runner takes from the app. Nothing of revokt's: every revokt name the test resolves must
# survive through the rules the artifacts ship (spec §5.2 "Consumer R8 rules"), and the test hands the probe those names
# as strings R8 never sees.
-keep class dev.revokt.consumer.minified.MinifiedProbe {
    public static *;
}

# The test APK leaves out the classes the app also has and links to the app's copies (AGP applies the app's mapping to
# it), so the app keeps the ones androidx.test's runner calls and the app itself does not, which R8 would otherwise
# remove: AndroidJUnitRunner.onCreate then crashes the process before any test runs. None is revokt's.
-keep class androidx.tracing.Trace { *; }
-keep class kotlin.LazyKt** { *; }
-keep class kotlin.jvm.internal.Lambda { *; }
