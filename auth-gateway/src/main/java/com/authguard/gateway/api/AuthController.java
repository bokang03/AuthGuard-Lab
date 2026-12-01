package com.authguard.gateway.api;

import com.authguard.gateway.risk.RiskDecision;
import com.authguard.gateway.risk.RiskScoreService;
import com.authguard.gateway.risk.RiskSignal;
import com.authguard.gateway.web.ClientKeyResolver;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 비대면 로그인 API (모의). 위험 판정이 먼저다:
 * BLOCKED → 403, STEP_UP_REQUIRED → 428(추가인증 필요), NORMAL → 자격 검증 결과(200/401).
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {
    public record LoginRequest(String username, String password) {
    }

    public record LoginResponse(RiskDecision decision, long score, boolean authenticated) {
    }

    private final RiskScoreService risk;
    private final DemoUserStore users;
    private final ClientKeyResolver clientKey;

    public AuthController(RiskScoreService risk, DemoUserStore users, ClientKeyResolver clientKey) {
        this.risk = risk;
        this.users = users;
        this.clientKey = clientKey;
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@RequestBody LoginRequest body, HttpServletRequest req) {
        String key = clientKey.resolve(req);
        RiskDecision before = risk.decide(key);
        if (before != RiskDecision.NORMAL) {
            return respond(before, risk.score(key), false);
        }
        boolean ok = users.matches(body.username(), body.password());
        long score = ok ? risk.score(key) : risk.record(key, RiskSignal.LOGIN_FAILURE);
        return respond(ok ? RiskDecision.NORMAL : RiskScoreService.decide(score, risk.thresholds()), score, ok);
    }

    private static ResponseEntity<LoginResponse> respond(RiskDecision decision, long score, boolean ok) {
        int status = switch (decision) {
            case NORMAL -> ok ? 200 : 401;
            case STEP_UP_REQUIRED -> 428;
            case BLOCKED -> 403;
        };
        return ResponseEntity.status(status).body(new LoginResponse(decision, score, ok));
    }
}
