package com.authguard.gateway.web;

import com.authguard.gateway.config.AuthGuardProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

/** 위험 점수를 쌓을 고객 식별키. 기본은 접속 IP, 신뢰 프록시 뒤라면 X-Forwarded-For 첫 값. */
@Component
public class ClientKeyResolver {
    private final AuthGuardProperties props;

    public ClientKeyResolver(AuthGuardProperties props) {
        this.props = props;
    }

    public String resolve(HttpServletRequest req) {
        if (props.trustForwardedFor()) {
            String xff = req.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) {
                return xff.split(",")[0].trim();
            }
        }
        return req.getRemoteAddr();
    }
}
