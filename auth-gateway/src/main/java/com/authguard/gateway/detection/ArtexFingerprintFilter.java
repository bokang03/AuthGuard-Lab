package com.authguard.gateway.detection;

import com.authguard.gateway.config.AuthGuardProperties;
import com.authguard.gateway.risk.RiskScoreService;
import com.authguard.gateway.risk.RiskSignal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 지문·행동 탐지 계층.
 * - 지문: artex_indicators.csv 의 target User-Agent 접두 일치 → 위험 점수 가산
 * - 행동: TODO 짧은 시간 내 경로 열거·변형 페이로드 반복 등 자율 정찰 패턴 (지문은 운영자가 바꿀 수 있으므로)
 * 여기서 바로 차단하지 않고 RiskScoreService 로 신호만 보낸다. 판정은 위험 점수제가 한다.
 */
@Component
public class ArtexFingerprintFilter extends OncePerRequestFilter {
    private final ArtexIndicatorRegistry registry;
    private final RiskScoreService risk;
    private final AuthGuardProperties props;

    public ArtexFingerprintFilter(ArtexIndicatorRegistry registry, RiskScoreService risk, AuthGuardProperties props) {
        this.registry = registry;
        this.risk = risk;
        this.props = props;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if (props.hardened() && registry.matchesUserAgent(req.getHeader("User-Agent"))) {
            risk.record(req.getRemoteAddr(), RiskSignal.ARTEX_FINGERPRINT);
        }
        chain.doFilter(req, res);
    }
}
