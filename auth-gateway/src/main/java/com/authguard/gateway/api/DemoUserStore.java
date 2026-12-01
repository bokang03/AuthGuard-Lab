package com.authguard.gateway.api;

import java.util.Map;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/** 실험용 모의 고객 저장소. 비밀번호는 기동 시 해시해 메모리에만 둔다 (실서비스 저장소 아님). */
@Component
public class DemoUserStore {
    private final PasswordEncoder encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
    private final Map<String, String> users = Map.of(
            "demo", encoder.encode("demo-pass-1234"),
            "customer01", encoder.encode("customer-pass-01"));
    private final String dummyHash = encoder.encode("timing-equalizer");

    public boolean matches(String username, String rawPassword) {
        if (username == null || rawPassword == null) return false;
        String hash = users.get(username);
        // 없는 사용자도 같은 비용의 비교를 해서 응답 시간으로 계정 존재 여부가 새지 않게 한다
        boolean ok = encoder.matches(rawPassword, hash != null ? hash : dummyHash);
        return hash != null && ok;
    }
}
