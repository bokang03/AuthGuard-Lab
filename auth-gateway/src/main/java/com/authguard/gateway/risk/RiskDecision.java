package com.authguard.gateway.risk;

/** 판정 결과. 이 이름은 감사 로그와 /policy-tuning 스킬이 그대로 집계한다. */
public enum RiskDecision {
    NORMAL,
    STEP_UP_REQUIRED,
    BLOCKED
}
