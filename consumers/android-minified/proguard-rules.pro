# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The app's own rules (#389): only MinifiedProbe, the instrumented test's one entry point into the minified app. Nothing
# of revokt's: every revokt name the test resolves must survive through the rules the artifacts ship (spec §5.2
# "Consumer R8 rules"), and the test hands the probe those names as strings R8 never sees.
-keep class dev.revokt.consumer.minified.MinifiedProbe {
    public static *;
}
