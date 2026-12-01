package com.authguard.gateway.risk;

/** 위험 신호와 기본 가중치. 가중치는 ops-runner 실험 결과로 조정한다. */
public enum RiskSignal {
    ARTEX_FINGERPRINT(50),
    JNDI_PAYLOAD(80),
    MALICIOUS_UPLOAD(80),
    LOGIN_FAILURE(10),
    RECON_BURST(30); // TODO: 행동 탐지(경로 열거 속도 등)

    private final int weight;

    RiskSignal(int weight) { this.weight = weight; }

    public int weight() { return weight; }
}
