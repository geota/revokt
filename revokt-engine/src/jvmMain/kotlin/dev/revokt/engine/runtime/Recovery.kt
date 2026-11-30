// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

/**
 * How `CrliteRuntime.recover` ended: whether the store read stays unresolved, the store failures it counted, each once, and
 * whether it served the pointer's `live` ([servedLive]); [cause] is what left it unresolved, when one was thrown.
 */
internal class Recovery(
    val unresolved: Boolean,
    val storeFailures: Int,
    val servedLive: Boolean,
    val cause: Throwable? = null,
)
