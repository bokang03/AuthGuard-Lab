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
    void 유니코드_전각_대소문자_date_우회() {
        assertThat(JndiNormalizer.isMalicious("\\u0024\\u007bjndi:ldap://x/a}")).isTrue();
        assertThat(JndiNormalizer.isMalicious("\uFF04\uFF5Bjndi:ldap://x/a\uFF5D")).isTrue();
        assertThat(JndiNormalizer.isMalicious("${JnDi:LdAp://x/a}")).isTrue();
        assertThat(JndiNormalizer.isMalicious("${${LoWeR:J}${UPPER:n}di:rmi://x/a}")).isTrue();
        assertThat(JndiNormalizer.isMalicious("${${date:'j'}${date:'n'}di:dns://x}")).isTrue();
        assertThat(JndiNormalizer.isMalicious("${${sys:nope:-j}ndi:ldaps://x/a}")).isTrue();
    }

    @Test
    void URL_인코딩과_유니코드_이스케이프를_섞은_다중_인코딩() {
        // %5Cu0024 → \u0024 → $
        assertThat(JndiNormalizer.isMalicious("%5Cu0024%7Bjndi:ldap://x/a%7D")).isTrue();
        assertThat(JndiNormalizer.isMalicious("%252524%25257Bjndi%25253Aldap%25253A%25252F%25252Fx%25257D")).isTrue();
    }

    @Test
    void 정상_입력은_통과() {
        assertThat(JndiNormalizer.isMalicious("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")).isFalse();
        assertThat(JndiNormalizer.isMalicious("hong.gildong@example.com")).isFalse();
        assertThat(JndiNormalizer.isMalicious("100%")).isFalse();
        assertThat(JndiNormalizer.isMalicious("{\"username\":\"demo\",\"password\":\"p@ss%word+1\"}")).isFalse();
        assertThat(JndiNormalizer.isMalicious("${user.name} 님 환영합니다")).isFalse();
        assertThat(JndiNormalizer.isMalicious("jndi 라는 단어만 있는 문장")).isFalse();
    }
}
