package com.authguard.gateway.risk;

import java.util.List;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

/**
 * Redis ZSET 기반 슬라이딩 윈도우.
 * member = "{uuid}:{weight}", score = 발생 시각(ms). 추가·만료 정리·합산을 Lua 로 원자적으로 처리한다.
 */
@Component
public class RedisRiskWindowStore implements RiskWindowStore {

    private static final DefaultRedisScript<Long> ADD_AND_SUM = new DefaultRedisScript<>("""
            local key, now, window, member = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), ARGV[3]
            redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
            if member ~= '' then
              redis.call('ZADD', key, now, member)
            end
            redis.call('PEXPIRE', key, window)
            local total = 0
            for _, m in ipairs(redis.call('ZRANGEBYSCORE', key, now - window, '+inf')) do
              total = total + tonumber(string.match(m, ':(%d+)$'))
            end
            return total
            """, Long.class);

    private final StringRedisTemplate redis;

    public RedisRiskWindowStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public long addAndSum(String key, long weight, long nowMillis, long windowMillis) {
        return run(key, nowMillis, windowMillis, UUID.randomUUID() + ":" + weight);
    }

    @Override
    public long sum(String key, long nowMillis, long windowMillis) {
        return run(key, nowMillis, windowMillis, "");
    }

    private long run(String key, long now, long window, String member) {
        Long r = redis.execute(ADD_AND_SUM, List.of(key), Long.toString(now), Long.toString(window), member);
        return r == null ? 0 : r;
    }
}
