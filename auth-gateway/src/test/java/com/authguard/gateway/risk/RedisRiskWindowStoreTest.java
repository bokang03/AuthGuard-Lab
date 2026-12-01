package com.authguard.gateway.risk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

/**
 * 실제 Redis 에서 Lua 슬라이딩 윈도우를 검증한다. localhost:6379 에 Redis 가 없으면 건너뛴다.
 * 비밀번호가 있으면 REDIS_PASSWORD 환경변수로 넘긴다. (docker compose up -d redis 후 실행)
 */
class RedisRiskWindowStoreTest {
    private LettuceConnectionFactory factory;
    private RedisRiskWindowStore store;
    private StringRedisTemplate redis;
    private final String key = "test:risk:" + UUID.randomUUID();

    @BeforeEach
    void setUp() {
        assumeTrue(redisReachable(), "localhost:6379 에 Redis 가 없어 건너뜀");
        var cfg = new RedisStandaloneConfiguration("localhost", 6379);
        String pw = System.getenv("REDIS_PASSWORD");
        if (pw != null && !pw.isBlank()) cfg.setPassword(pw);
        factory = new LettuceConnectionFactory(cfg);
        factory.afterPropertiesSet();
        factory.start();
        redis = new StringRedisTemplate(factory);
        store = new RedisRiskWindowStore(redis);
    }

    @AfterEach
    void tearDown() {
        if (factory != null) {
            redis.delete(key);
            factory.destroy();
        }
    }

    @Test
    void 윈도우_안의_가중치만_합산한다() {
        assertThat(store.addAndSum(key, 50, 1_000, 600_000)).isEqualTo(50);
        assertThat(store.addAndSum(key, 30, 2_000, 600_000)).isEqualTo(80);
        assertThat(store.sum(key, 600_999, 600_000)).isEqualTo(80);
        assertThat(store.sum(key, 601_000, 600_000)).as("첫 이벤트 만료").isEqualTo(30);
        assertThat(store.sum(key, 602_000, 600_000)).isZero();
    }

    @Test
    void 같은_시각_같은_가중치도_각각_센다() {
        store.addAndSum(key, 10, 5_000, 60_000);
        assertThat(store.addAndSum(key, 10, 5_000, 60_000)).isEqualTo(20);
    }

    private static boolean redisReachable() {
        try (var s = new Socket()) {
            s.connect(new InetSocketAddress("localhost", 6379), 300);
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
