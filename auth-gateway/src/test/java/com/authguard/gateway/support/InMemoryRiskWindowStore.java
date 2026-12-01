package com.authguard.gateway.support;

import com.authguard.gateway.risk.RiskWindowStore;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** 테스트용 슬라이딩 윈도우 (Redis 없이 같은 의미를 재현). */
public class InMemoryRiskWindowStore implements RiskWindowStore {
    private record Event(long at, long weight) {
    }

    private final Map<String, Deque<Event>> events = new ConcurrentHashMap<>();

    @Override
    public synchronized long addAndSum(String key, long weight, long nowMillis, long windowMillis) {
        events.computeIfAbsent(key, k -> new ArrayDeque<>()).addLast(new Event(nowMillis, weight));
        return sum(key, nowMillis, windowMillis);
    }

    @Override
    public synchronized long sum(String key, long nowMillis, long windowMillis) {
        Deque<Event> q = events.get(key);
        if (q == null) return 0;
        q.removeIf(e -> e.at() <= nowMillis - windowMillis);
        return q.stream().mapToLong(Event::weight).sum();
    }

    public synchronized void clear() {
        events.clear();
    }
}
