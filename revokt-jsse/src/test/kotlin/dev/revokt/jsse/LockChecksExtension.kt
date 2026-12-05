// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import org.junit.jupiter.api.extension.AfterEachCallback
import org.junit.jupiter.api.extension.ExtensionContext

/**
 * Fails a test during which a lock guard failed on any thread (#462, [LockChecks]): the loader's executor swallows what
 * its tasks throw, so a guard that fails there would otherwise pass unseen. Registered for every revokt-jsse test class
 * through JUnit's extension autodetection (`META-INF/services`, turned on in this module's test task).
 */
class LockChecksExtension : AfterEachCallback {
    override fun afterEach(context: ExtensionContext) {
        LockChecks.takeFailure()?.let { throw AssertionError("a lock guard failed during this test (#462)", it) }
    }
}
