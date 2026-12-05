# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The test APK's rules (#389): AGP runs R8 over the test APK of a minified build too. androidx.test names Error Prone's
# annotations, which nothing ships at runtime.
-dontwarn com.google.errorprone.annotations.**
