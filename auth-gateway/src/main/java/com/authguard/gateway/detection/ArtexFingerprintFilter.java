package com.authguard.gateway.detection;

import com.authguard.gateway.config.AuthGuardProperties;
import com.authguard.gateway.risk.RiskScoreService;
import com.authguard.gateway.risk.RiskSignal;
import com.authguard.gateway.risk.RiskWindowStore;
import com.authguard.gateway.web.ClientKeyResolver;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 지문·행동 탐지 계층.
 * <ul>
 *   <li>지문: artex_indicators.csv 의 target User-Agent 접두 일치 → ARTEX_FINGERPRINT</li>
 *   <li>행동: 최근 recon.window 안에 404 가 recon.max-not-found 를 넘으면 → RECON_BURST
 *       (User-Agent 는 운영자가 바꿀 수 있으므로 지문이 없어도 경로 열거형 정찰을 잡기 위함)</li>
 * </ul>
 * 여기서 직접 차단하지 않고 신호만 보낸다. 판정은 RiskScoreService 가 한다.
 */
@Component
public class ArtexFingerprintFilter extends OncePerRequestFilter {
    private final ArtexIndicatorRegistry registry;
    private final RiskScoreService risk;
    private final RiskWindowStore window;
    private final ClientKeyResolver clientKey;
    private final AuthGuardProperties props;

    public ArtexFingerprintFilter(ArtexIndicatorRegistry registry, RiskScoreService risk, RiskWindowStore window,
                                  ClientKeyResolver clientKey, AuthGuardProperties props) {
        this.registry = registry;
        this.risk = risk;
        this.window = window;
        this.clientKey = clientKey;
        this.props = props;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if (!props.hardened()) {
            chain.doFilter(req, res);
            return;
        }
        String client = clientKey.resolve(req);
        if (registry.matchesUserAgent(req.getHeader("User-Agent"))) {
            risk.record(client, RiskSignal.ARTEX_FINGERPRINT);
        }
        chain.doFilter(req, res);
        if (res.getStatus() == HttpServletResponse.SC_NOT_FOUND) {
            long windowMs = props.recon().windowSeconds() * 1000;
            long misses = window.addAndSum("recon:" + client, 1, System.currentTimeMillis(), windowMs);
            if (misses == props.recon().maxNotFound() + 1L) { // 임계치를 넘는 순간 한 번만 신호
                risk.record(client, RiskSignal.RECON_BURST);
            }
        }
    }
}
