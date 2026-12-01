package com.authguard.gateway.risk;

import com.authguard.gateway.config.AuthGuardProperties;
import java.time.Duration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

/**
 * Redis 기반 위험 점수제. 영구 IP 차단 대신 윈도우 내 누적 점수로 통과/추가인증/차단을 판정한다.
 * key: risk:{clientKey}  (NAT 뒤 정상 고객 다수를 고려한 clientKey 설계는 docs/report.md 실험 대상)
 */
@Service
public class RiskScoreService {
    private final StringRedisTemplate redis;
    private final AuthGuardProperties props;

    public RiskScoreService(StringRedisTemplate redis, AuthGuardProperties props) {
        this.redis = redis;
        this.props = props;
    }

    public long record(String clientKey, RiskSignal signal) {
        String key = "risk:" + clientKey;
        Long score = redis.opsForValue().increment(key, signal.weight());
        redis.expire(key, Duration.ofSeconds(props.risk().windowSeconds()));
        return score == null ? 0 : score;
    }

    public long score(String clientKey) {
        String v = redis.opsForValue().get("risk:" + clientKey);
        return v == null ? 0 : Long.parseLong(v);
    }

    public RiskDecision decide(String clientKey) {
        return decide(score(clientKey), props.risk());
    }

    public static RiskDecision decide(long score, AuthGuardProperties.Risk risk) {
        if (score >= risk.blockThreshold()) return RiskDecision.BLOCKED;
        if (score >= risk.stepupThreshold()) return RiskDecision.STEP_UP_REQUIRED;
        return RiskDecision.ALLOW;
    }
}
