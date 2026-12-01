package com.authguard.gateway.api;

import com.authguard.gateway.risk.RiskDecision;
import com.authguard.gateway.risk.RiskScoreService;
import com.authguard.gateway.risk.RiskSignal;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** 비대면 로그인 API (모의). 자격 검증은 TODO, 지금은 위험 판정 흐름만 연결. */
@RestController
@RequestMapping("/api/auth")
public class AuthController {
    public record LoginRequest(String username, String password) {
    }

    public record LoginResponse(RiskDecision decision, long score) {
    }

    private final RiskScoreService risk;

    public AuthController(RiskScoreService risk) {
        this.risk = risk;
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@RequestBody LoginRequest body, HttpServletRequest req) {
        String key = req.getRemoteAddr();
        boolean ok = false; // TODO: 모의 사용자 저장소로 검증
        if (!ok) risk.record(key, RiskSignal.LOGIN_FAILURE);
        RiskDecision decision = risk.decide(key);
        int status = switch (decision) {
            case ALLOW -> ok ? 200 : 401;
            case STEP_UP_REQUIRED -> 428; // 추가인증 필요
            case BLOCKED -> 403;
        };
        return ResponseEntity.status(status).body(new LoginResponse(decision, risk.score(key)));
    }
}
