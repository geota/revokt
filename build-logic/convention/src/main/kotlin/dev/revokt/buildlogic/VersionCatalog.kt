// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import org.gradle.api.Project
import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.kotlin.dsl.getByType

/** Reads the one version catalog from a convention plugin (the plugin classpath cannot use the `libs` accessor). */
internal object VersionCatalog {
    private fun catalog(project: Project) =
        runCatching { project.extensions.getByType<VersionCatalogsExtension>().named("libs") }.getOrNull()

    /** Defaults mirror gradle/libs.versions.toml and serve only TestKit projects, which carry no catalog. */
    fun ktlint(project: Project): String =
        catalog(project)?.findVersion("ktlint")?.orElse(null)?.requiredVersion ?: "1.8.0"

    fun gummyBears(project: Project): String =
        catalog(project)?.findLibrary("gummy-bears-api28")?.orElse(null)?.get()
            ?.let { "${it.module}:${it.versionConstraint.requiredVersion}@signature" }
            ?: "com.toasttab.android:gummy-bears-api-28:0.16.0@signature"

    fun kotlin(project: Project): String =
        catalog(project)?.findVersion("kotlin")?.orElse(null)?.requiredVersion ?: "2.4.21"

    fun androidCompileSdk(project: Project): Int =
        (catalog(project)?.findVersion("android-compileSdk")?.orElse(null)?.requiredVersion ?: "36").toInt()

    fun robolectricAndroidAll(project: Project): String =
        catalog(project)?.findLibrary("robolectric-android-all")?.orElse(null)?.get()
            ?.let { "${it.module}:${it.versionConstraint.requiredVersion}" }
            ?: "org.robolectric:android-all-instrumented:16-robolectric-13921718-2-i7"

    fun androidxTestRunner(project: Project): String =
        catalog(project)?.findLibrary("androidx-test-runner")?.orElse(null)?.get()
            ?.let { "${it.module}:${it.versionConstraint.requiredVersion}" }
            ?: "androidx.test:runner:1.7.0"
}
