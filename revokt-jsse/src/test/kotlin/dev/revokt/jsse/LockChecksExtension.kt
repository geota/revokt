// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import org.junit.jupiter.api.extension.AfterAllCallback
import org.junit.jupiter.api.extension.AfterEachCallback
import org.junit.jupiter.api.extension.ExtensionContext

/**
 * Fails a test during which a lock guard failed on any thread (#462, [LockChecks]): the loader's executor swallows what
 * its tasks throw, so a guard that fails there would otherwise pass unseen. Checked after each test, and again after
 * each class, so a failure in class-level setup or teardown, or from a loader still running after the last test's
 * `afterEach`, fails that class instead of the next test or nothing. Registered for every revokt-jsse test class
 * through JUnit's extension autodetection (`META-INF/services`, turned on in this module's test task).
 */
class LockChecksExtension :
    AfterEachCallback,
    AfterAllCallback {
    override fun afterEach(context: ExtensionContext) = checkNoFailure("this test")

    override fun afterAll(context: ExtensionContext) = checkNoFailure("${context.displayName}, outside its tests")

    private fun checkNoFailure(where: String) {
        LockChecks.takeFailure()?.let { throw AssertionError("a lock guard failed during $where (#462)", it) }
    }
}
