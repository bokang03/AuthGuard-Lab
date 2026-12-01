package com.authguard.gateway.jndi;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class JndiNormalizerTest {

    @Test
    void 평문_페이로드() {
        assertThat(JndiNormalizer.isMalicious("${jndi:ldap://127.0.0.1:1389/a}")).isTrue();
    }

    @Test
    void lower_와_기본값_lookup_우회() {
        assertThat(JndiNormalizer.isMalicious("${${lower:j}ndi:ldap://x/a}")).isTrue();
        assertThat(JndiNormalizer.isMalicious("${${::-j}${::-n}${::-d}${::-i}:ldap://x/a}")).isTrue();
        assertThat(JndiNormalizer.isMalicious("${${env:NOPE:-j}ndi:ldap://x/a}")).isTrue();
    }

    @Test
    void URL_이중_인코딩_우회() {
        assertThat(JndiNormalizer.isMalicious("%2524%257Bjndi:ldap://x/a%257D")).isTrue();
    }

    @Test
    void 정상_입력은_통과() {
        assertThat(JndiNormalizer.isMalicious("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")).isFalse();
        assertThat(JndiNormalizer.isMalicious("hong.gildong@example.com")).isFalse();
        assertThat(JndiNormalizer.isMalicious("100%")).isFalse();
    }
}
