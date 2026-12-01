package com.authguard.gateway.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * @param hardened          false 면 Before(vulnerable) 모드: 방어 계층을 모두 우회해 취약 동작을 재현한다.
 * @param trustForwardedFor true 면 X-Forwarded-For 첫 값을 고객 식별키로 쓴다 (신뢰할 프록시 뒤에서만).
 */
@ConfigurationProperties(prefix = "authguard")
public record AuthGuardProperties(
        @DefaultValue("true") boolean hardened,
        @DefaultValue("classpath:security/artex_indicators.csv") String indicatorsPath,
        @DefaultValue("false") boolean trustForwardedFor,
        @DefaultValue Risk risk,
        @DefaultValue Recon recon,
        @DefaultValue Upload upload) {

    public record Risk(
            @DefaultValue("40") int stepupThreshold,
            @DefaultValue("80") int blockThreshold,
            @DefaultValue("600") long windowSeconds) {
    }

    public record Recon(
            @DefaultValue("60") long windowSeconds,
            @DefaultValue("20") int maxNotFound) {
    }

    public record Upload(
            @DefaultValue("authguard-data/quarantine") String quarantineDir,
            @DefaultValue("authguard-data/vulnerable-uploads") String vulnerableDir,
            @DefaultValue("40000000") long maxPixels) {
    }
}
