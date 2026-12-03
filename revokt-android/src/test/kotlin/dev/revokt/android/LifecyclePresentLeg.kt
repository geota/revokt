// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.ProcessLifecycleOwner
import dev.revokt.RevoktInternalApi

/** [RevoktLifecycleAbsentTest]'s leg with AndroidX Lifecycle, apart so that class names no Lifecycle type. */
internal object LifecyclePresentLeg {
    /** How many observers one registration on the main thread adds; the added one is removed again. */
    fun registersOne(): Int {
        val registry = ProcessLifecycleOwner.get().lifecycle as LifecycleRegistry
        val before = registry.observerCount
        val observer = checkNotNull(RevoktAndroid.registerObserver { error("unused") })
        val after = registry.observerCount
        RevoktAndroid.unregisterObserver(observer)
        check(registry.observerCount == before) { "unregisterObserver on the main thread removes it at once" }
        return after - before
    }
}
