// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The Android floor's consumer (spec §3, §11, Appendix A; DECISIONS D15, B89): its own build on its own Gradle 8.x
// wrapper, since no AGP 8.x applies on the repository's Gradle 9 (#378). It resolves the published artifacts from mavenLocal, as the
// other consumers do, and everything else from Google's Maven and Maven Central, verified by its own
// gradle/verification-metadata.xml.
rootProject.name = "android-consumer"

pluginManagement {
    repositories {
        google()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // The artifacts under test come only from mavenLocal, where publishAllToMavenLocal put them in the same run.
        exclusiveContent {
            forRepository { mavenLocal() }
            filter { includeGroup("dev.revokt") }
        }
        google()
        mavenCentral()
    }
    versionCatalogs {
        create("libs") { from(files("../../gradle/libs.versions.toml")) }
    }
}
