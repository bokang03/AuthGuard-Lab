package com.authguard.gateway.risk;

import static org.assertj.core.api.Assertions.assertThat;

import com.authguard.gateway.config.AuthGuardProperties;
import org.junit.jupiter.api.Test;

class RiskScoreServiceTest {
    private final AuthGuardProperties.Risk risk = new AuthGuardProperties.Risk(40, 80, 600);

    @Test
    void 임계치_경계에서_판정이_바뀐다() {
        assertThat(RiskScoreService.decide(39, risk)).isEqualTo(RiskDecision.ALLOW);
        assertThat(RiskScoreService.decide(40, risk)).isEqualTo(RiskDecision.STEP_UP_REQUIRED);
        assertThat(RiskScoreService.decide(80, risk)).isEqualTo(RiskDecision.BLOCKED);
    }
}
