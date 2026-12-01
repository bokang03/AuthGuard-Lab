package com.authguard.gateway.risk;

import com.authguard.gateway.config.AuthGuardProperties;
import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Redis 슬라이딩 윈도우 위험 점수제. 영구 IP 차단 대신 최근 window 안의 누적 점수로
 * NORMAL / STEP_UP_REQUIRED / BLOCKED 를 판정한다. 점수는 시간이 지나면 이벤트 단위로 자연 감소한다.
 * key: risk:{clientKey}
 */
@Service
public class RiskScoreService {
    private static final Logger audit = LoggerFactory.getLogger("AUTHGUARD_AUDIT");

    private final RiskWindowStore store;
    private final AuthGuardProperties props;
    private final Clock clock;

    @Autowired
    public RiskScoreService(RiskWindowStore store, AuthGuardProperties props) {
        this(store, props, Clock.systemUTC());
    }

    RiskScoreService(RiskWindowStore store, AuthGuardProperties props, Clock clock) {
        this.store = store;
        this.props = props;
        this.clock = clock;
    }

    /** 신호를 기록하고 갱신된 점수를 돌려준다. */
    public long record(String clientKey, RiskSignal signal) {
        long score = store.addAndSum(key(clientKey), signal.weight(), clock.millis(), windowMillis());
        audit.info("signal={} client={} score={} decision={}", signal, clientKey, score, decide(score, props.risk()));
        return score;
    }

    public long score(String clientKey) {
        return store.sum(key(clientKey), clock.millis(), windowMillis());
    }

    public RiskDecision decide(String clientKey) {
        return decide(score(clientKey), props.risk());
    }

    public static RiskDecision decide(long score, AuthGuardProperties.Risk risk) {
        if (score >= risk.blockThreshold()) return RiskDecision.BLOCKED;
        if (score >= risk.stepupThreshold()) return RiskDecision.STEP_UP_REQUIRED;
        return RiskDecision.NORMAL;
    }

    public AuthGuardProperties.Risk thresholds() {
        return props.risk();
    }

    private long windowMillis() {
        return props.risk().windowSeconds() * 1000;
    }

    private static String key(String clientKey) {
        return "risk:" + clientKey;
    }
}
