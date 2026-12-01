package com.authguard.gateway.risk;

import static org.assertj.core.api.Assertions.assertThat;

import com.authguard.gateway.config.AuthGuardProperties;
import com.authguard.gateway.support.InMemoryRiskWindowStore;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class RiskScoreServiceTest {
    private final AuthGuardProperties.Risk risk = new AuthGuardProperties.Risk(40, 80, 600);
    private final AtomicLong now = new AtomicLong(1_000_000);
    private final Clock clock = new Clock() {
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId z) { return this; }
        @Override public Instant instant() { return Instant.ofEpochMilli(now.get()); }
    };
    private final AuthGuardProperties props = new AuthGuardProperties(true, "x", false, risk,
            new AuthGuardProperties.Recon(60, 20), new AuthGuardProperties.Upload("q", "v", 1));
    private final RiskScoreService service = new RiskScoreService(new InMemoryRiskWindowStore(), props, clock);

    @Test
    void 임계치_경계에서_판정이_바뀐다() {
        assertThat(RiskScoreService.decide(39, risk)).isEqualTo(RiskDecision.NORMAL);
        assertThat(RiskScoreService.decide(40, risk)).isEqualTo(RiskDecision.STEP_UP_REQUIRED);
        assertThat(RiskScoreService.decide(79, risk)).isEqualTo(RiskDecision.STEP_UP_REQUIRED);
        assertThat(RiskScoreService.decide(80, risk)).isEqualTo(RiskDecision.BLOCKED);
    }

    @Test
    void 신호가_쌓이면_NORMAL_에서_STEP_UP_을_거쳐_BLOCKED_가_된다() {
        assertThat(service.decide("1.2.3.4")).isEqualTo(RiskDecision.NORMAL);
        service.record("1.2.3.4", RiskSignal.ARTEX_FINGERPRINT); // 50
        assertThat(service.decide("1.2.3.4")).isEqualTo(RiskDecision.STEP_UP_REQUIRED);
        service.record("1.2.3.4", RiskSignal.RECON_BURST);       // 80
        assertThat(service.decide("1.2.3.4")).isEqualTo(RiskDecision.BLOCKED);
        assertThat(service.decide("5.6.7.8")).as("다른 고객은 영향 없음").isEqualTo(RiskDecision.NORMAL);
    }

    @Test
    void 슬라이딩_윈도우라_오래된_신호부터_하나씩_빠진다() {
        service.record("c", RiskSignal.ARTEX_FINGERPRINT);      // t=0, 50
        now.addAndGet(300_000);
        service.record("c", RiskSignal.RECON_BURST);            // t=300s, 30 → 80
        assertThat(service.decide("c")).isEqualTo(RiskDecision.BLOCKED);

        now.addAndGet(300_001);                                 // t=600.001s: 첫 신호만 만료
        assertThat(service.score("c")).isEqualTo(30);
        assertThat(service.decide("c")).isEqualTo(RiskDecision.NORMAL);

        now.addAndGet(300_000);                                 // 두 번째도 만료
        assertThat(service.score("c")).isZero();
    }
}
