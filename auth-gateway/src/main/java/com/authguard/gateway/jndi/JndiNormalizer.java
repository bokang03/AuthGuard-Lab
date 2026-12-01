package com.authguard.gateway.jndi;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Log4Shell 류 페이로드를 정규화한 뒤 jndi lookup 존재 여부를 본다.
 * 공격자는 ${${lower:j}ndi:...}, ${${::-j}${::-n}di:...}, 다중 URL 인코딩 등으로 문자열 매칭을 우회한다.
 * 정규화 순서: 반복 URL 디코딩 → 중첩 lookup 치환(안쪽부터) → 소문자화.
 */
public final class JndiNormalizer {
    private static final int MAX_ROUNDS = 8;
    private static final Pattern INNER_LOOKUP = Pattern.compile("\\$\\{([^${}]*)}");

    private JndiNormalizer() {
    }

    public static String normalize(String raw) {
        String s = raw;
        for (int i = 0; i < MAX_ROUNDS; i++) {
            String decoded;
            try {
                decoded = URLDecoder.decode(s, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                break; // 잘못된 % 시퀀스: 지금까지 디코딩한 값으로 진행
            }
            if (decoded.equals(s)) break;
            s = decoded;
        }
        for (int i = 0; i < MAX_ROUNDS; i++) {
            Matcher m = INNER_LOOKUP.matcher(s);
            StringBuilder sb = new StringBuilder();
            boolean changed = false;
            while (m.find()) {
                String resolved = resolve(m.group(1));
                if (resolved != null) changed = true;
                m.appendReplacement(sb, Matcher.quoteReplacement(resolved != null ? resolved : m.group()));
            }
            m.appendTail(sb);
            if (!changed) break;
            s = sb.toString();
        }
        return s.toLowerCase(Locale.ROOT);
    }

    public static boolean isMalicious(String raw) {
        if (raw == null || raw.isEmpty()) return false;
        String n = normalize(raw);
        return n.contains("${jndi:") || n.contains("jndi:ldap") || n.contains("jndi:rmi") || n.contains("jndi:dns");
    }

    /** 우회용 lookup 을 평문으로 펼친다. 알 수 없는 lookup 은 null(그대로 둠). */
    private static String resolve(String body) {
        if (body.startsWith("lower:")) return body.substring("lower:".length());
        if (body.startsWith("upper:")) return body.substring("upper:".length());
        if (body.startsWith("::-")) return body.substring(3);
        int dflt = body.indexOf(":-"); // ${env:NOPE:-j}
        if (dflt >= 0 && !body.startsWith("jndi:")) return body.substring(dflt + 2);
        return null;
    }
}
