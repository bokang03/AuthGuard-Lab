package com.authguard.gateway.risk;

/**
 * 슬라이딩 윈도우 저장소. 이벤트마다 (시각, 가중치)를 남기고, 지금으로부터 window 안의 합만 센다.
 * 고정 TTL 카운터와 달리 윈도우 경계에서 점수가 한꺼번에 0 으로 리셋되지 않는다.
 */
public interface RiskWindowStore {

    /** 이벤트를 추가하고, 오래된 이벤트를 지운 뒤 윈도우 안의 가중치 합을 돌려준다. */
    long addAndSum(String key, long weight, long nowMillis, long windowMillis);

    /** 윈도우 안의 가중치 합 (읽기 전용). */
    long sum(String key, long nowMillis, long windowMillis);
}
