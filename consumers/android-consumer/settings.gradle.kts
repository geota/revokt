// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The Android floor's consumer (spec §3, §11, Appendix A; DECISIONS D15, B89): its own build on its own Gradle 8.x
// wrapper, since no AGP 8.x applies on the repository's Gradle 9 (#378). It resolves the published artifacts from
// mavenLocal, as the other consumers do, androidx.*, com.android.* and com.google.testing.platform from Google's Maven
// only, and everything else from Maven Central, all verified by its own gradle/verification-metadata.xml.
rootProject.name = "android-consumer"

pluginManagement {
    repositories {
        mavenCentral()
        // Google's groups come only from google(), and nothing else does, as in the root settings (#463), plus AGP 8's
        // com.google.testing.platform. Not com.google.android.*: Central hosts some of its subgroups.
        exclusiveContent {
            forRepository { google() }
            filter {
                includeGroupByRegex("androidx\\..*")
                includeGroupByRegex("com\\.android(\\..*)?")
                // AGP 8.10's Unified Test Platform, on its plugin classpath, which only Google's Maven hosts.
                includeGroup("com.google.testing.platform")
            }
        }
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
        mavenCentral()
        exclusiveContent {
            forRepository { google() }
            filter {
                includeGroupByRegex("androidx\\..*")
                includeGroupByRegex("com\\.android(\\..*)?")
                // AGP 8.10's Unified Test Platform, on its plugin classpath, which only Google's Maven hosts.
                includeGroup("com.google.testing.platform")
            }
        }
    }
    versionCatalogs {
        create("libs") { from(files("../../gradle/libs.versions.toml")) }
    }
}
