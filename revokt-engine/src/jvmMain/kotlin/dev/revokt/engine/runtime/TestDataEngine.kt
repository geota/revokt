// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi

/**
 * An engine that holds its own test data instead of installed generations (spec testing.md, `FakeRevokt.setRevoked`):
 * revokt-testing's engine, the one implementation. The runtime hook that publishes such an engine's own generation
 * ([CrliteRuntime.publishTestGeneration], reached through `Revokt.publishTestGeneration`) refuses every other engine,
 * the Kotlin engine included, so a production `Revokt` can never take it. `@RevoktInternalApi`: implemented by
 * revokt-testing only, never by a consumer.
 */
@RevoktInternalApi
public interface TestDataEngine : RevocationEngine
