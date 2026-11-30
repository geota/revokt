// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The Android binding (spec §3 module table, §5.2 and docs/spec/android.md): empty until its classes land; the
// android-library convention, the consumer R8 rules file and the BOM entry first (#378).
plugins {
    id("revokt.android-library")
}

android {
    namespace = "dev.revokt.android"
}

dependencies {
    // Spec §3 "Dependency scopes": revokt-jsse is api in every binding (its types cross the builder signatures).
    api(project(":revokt-jsse"))
}
