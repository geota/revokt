// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
package dev.revokt.consumer.android;

import static org.junit.Assert.assertEquals;

import dev.revokt.cel.RevoktCel;
import org.junit.Test;

/** An app's own test that its JSON is its expression, compiled (spec §4.1, §4.3): the only place it needs revokt-cel. */
public final class DistrustConditionJsonTest {
    @Test
    public void conditionIsCompiled() {
        assertEquals(
                RevoktCel.compileDistrustCondition("cert.isIssuer && !(cert.key in [\"RSA\", \"EC_P384\", \"ML_DSA\"])").toJson(),
                ConsumerApplication.CONDITION_JSON);
    }

    @Test
    public void exemptionIsCompiled() {
        assertEquals(
                RevoktCel.compileExemption("path.platformOnly && dnsWithin(host.dns, \"corp.example\")").toJson(),
                ConsumerApplication.EXEMPTION_JSON);
    }
}
