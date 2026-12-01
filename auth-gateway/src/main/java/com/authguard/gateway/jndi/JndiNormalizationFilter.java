package com.authguard.gateway.jndi;

import com.authguard.gateway.config.AuthGuardProperties;
import com.authguard.gateway.risk.RiskScoreService;
import com.authguard.gateway.risk.RiskSignal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Collections;
import java.util.stream.Stream;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** 헤더·쿼리·URI 를 정규화해 JNDI lookup 패턴이 있으면 400 으로 거부. (JSON 본문 검사는 TODO) */
@Component
public class JndiNormalizationFilter extends OncePerRequestFilter {
    private final AuthGuardProperties props;
    private final RiskScoreService risk;

    public JndiNormalizationFilter(AuthGuardProperties props, RiskScoreService risk) {
        this.props = props;
        this.risk = risk;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if (props.hardened() && containsJndi(req)) {
            risk.record(req.getRemoteAddr(), RiskSignal.JNDI_PAYLOAD);
            res.sendError(HttpServletResponse.SC_BAD_REQUEST, "rejected");
            return;
        }
        chain.doFilter(req, res);
    }

    private boolean containsJndi(HttpServletRequest req) {
        Stream<String> headers = Collections.list(req.getHeaderNames()).stream()
                .flatMap(h -> Collections.list(req.getHeaders(h)).stream());
        Stream<String> params = req.getParameterMap().values().stream().flatMap(Stream::of);
        Stream<String> uri = Stream.of(req.getRequestURI(), req.getQueryString());
        return Stream.of(headers, params, uri).flatMap(s -> s).anyMatch(JndiNormalizer::isMalicious);
    }
}
