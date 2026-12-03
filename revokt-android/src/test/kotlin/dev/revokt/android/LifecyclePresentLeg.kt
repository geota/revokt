// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import androidx.lifecycle.LifecycleObserver
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.ProcessLifecycleOwner

/** [RevoktLifecycleAbsentTest]'s leg with AndroidX Lifecycle, apart so that class names no Lifecycle type. */
internal object LifecyclePresentLeg {
    /** How many observers one registration on the main thread adds; the added one is removed again. */
    fun registersOne(): Int {
        val registry = ProcessLifecycleOwner.get().lifecycle as LifecycleRegistry
        val before = registry.observerCount
        val observer = RevoktAndroid.registerObserver { error("unused") } as LifecycleObserver
        val after = registry.observerCount
        registry.removeObserver(observer)
        return after - before
    }
}
