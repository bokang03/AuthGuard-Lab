package com.authguard.gateway.config;

import com.authguard.gateway.detection.ArtexFingerprintFilter;
import com.authguard.gateway.jndi.JndiNormalizationFilter;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.SecurityContextHolderFilter;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http,
                                    JndiNormalizationFilter jndiFilter,
                                    ArtexFingerprintFilter artexFilter) throws Exception {
        http
                .csrf(c -> c.disable()) // TODO: 실제 인증 플로우를 붙일 때 토큰 기반으로 재검토
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/error", "/actuator/health", "/api/auth/**", "/api/documents/**").permitAll()
                        .anyRequest().authenticated())
                // 요청 정규화(JNDI) → 지문 탐지(ARTEX) 순서로 가장 앞단에 배치
                .addFilterBefore(jndiFilter, SecurityContextHolderFilter.class)
                .addFilterAfter(artexFilter, JndiNormalizationFilter.class);
        return http.build();
    }

    // 두 필터는 Security 체인 안에서만 돌도록 서블릿 컨테이너 자동 등록을 끈다 (이중 실행 방지)
    @Bean
    FilterRegistrationBean<JndiNormalizationFilter> jndiFilterRegistration(JndiNormalizationFilter f) {
        var r = new FilterRegistrationBean<>(f);
        r.setEnabled(false);
        return r;
    }

    @Bean
    FilterRegistrationBean<ArtexFingerprintFilter> artexFilterRegistration(ArtexFingerprintFilter f) {
        var r = new FilterRegistrationBean<>(f);
        r.setEnabled(false);
        return r;
    }
}
