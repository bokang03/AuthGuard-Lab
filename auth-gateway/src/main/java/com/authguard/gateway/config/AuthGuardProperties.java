package com.authguard.gateway.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * @param hardened false 면 Before 모드: 방어 계층을 모두 우회해 취약 동작을 재현한다.
 */
@ConfigurationProperties(prefix = "authguard")
public record AuthGuardProperties(
        @DefaultValue("true") boolean hardened,
        @DefaultValue("classpath:security/artex_indicators.csv") String indicatorsPath,
        @DefaultValue Risk risk) {

    public record Risk(
            @DefaultValue("40") int stepupThreshold,
            @DefaultValue("80") int blockThreshold,
            @DefaultValue("600") long windowSeconds) {
    }
}
