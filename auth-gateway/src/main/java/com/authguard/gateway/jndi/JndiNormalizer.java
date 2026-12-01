package com.authguard.gateway.jndi;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Log4Shell 류 페이로드를 정규화한 뒤 JNDI lookup 존재 여부를 판정한다.
 * <p>공격자가 쓰는 우회:
 * <ul>
 *   <li>다중 URL 인코딩: {@code %2524%257Bjndi:...}</li>
 *   <li>유니코드/JSON 이스케이프: {@code ${jndi:...}, 전각 문자 {@code ＄｛jndi:}</li>
 *   <li>중첩 lookup: {@code ${${lower:j}ndi:}}, {@code ${${::-j}ndi:}}, {@code ${${env:X:-j}ndi:}}, {@code ${${date:'j'}ndi:}}</li>
 *   <li>대소문자: {@code ${JnDi:}}, {@code ${LoWeR:j}}</li>
 * </ul>
 * 정규화 순서: (URL 디코딩 ↔ 유니코드 이스케이프 해제)를 변화가 없을 때까지 반복 → NFKC → 안쪽부터 lookup 펼치기 → 소문자화.
 */
public final class JndiNormalizer {
    private static final int MAX_ROUNDS = 10;
    private static final int MAX_INPUT = 64 * 1024;
    private static final Pattern INNER_LOOKUP = Pattern.compile("\\$\\{([^${}]*)}");
    private static final Pattern UNICODE_ESCAPE = Pattern.compile("\\\\u([0-9a-fA-F]{4})");
    private static final Pattern DATE_LITERAL = Pattern.compile("(?i)^date:'([^']*)'$");
    /** 정규화 후 위험 판정. lookup 이 남아 있거나 jndi 프로토콜 흔적이 있으면 차단. */
    private static final Pattern MALICIOUS = Pattern.compile("\\$\\{jndi:|jndi:(ldaps?|rmi|dns|iiop|nis|nds|corba|http)");

    private JndiNormalizer() {
    }

    public static String normalize(String raw) {
        String s = raw.length() > MAX_INPUT ? raw.substring(0, MAX_INPUT) : raw;
        for (int i = 0; i < MAX_ROUNDS; i++) {
            String next = unescapeUnicode(urlDecode(s));
            if (next.equals(s)) break;
            s = next;
        }
        s = Normalizer.normalize(s, Normalizer.Form.NFKC); // 전각 ＄｛ → ${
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
        return MALICIOUS.matcher(normalize(raw)).find();
    }

    private static String urlDecode(String s) {
        if (s.indexOf('%') < 0 && s.indexOf('+') < 0) return s;
        try {
            return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8); // '+' 는 공백으로 바꾸지 않음
        } catch (IllegalArgumentException e) {
            // 잘못된 % 시퀀스("100%")는 그 부분만 남기고 유효한 %XX 만 푼다
            return decodeValidPercents(s);
        }
    }

    private static String decodeValidPercents(String s) {
        Matcher m = Pattern.compile("(%[0-9a-fA-F]{2})+").matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String decoded;
            try {
                decoded = URLDecoder.decode(m.group(), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                decoded = m.group();
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(decoded));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String unescapeUnicode(String s) {
        if (s.indexOf('\\') < 0) return s;
        Matcher m = UNICODE_ESCAPE.matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(m.group(1), 16))));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** 우회용 lookup 을 평문으로 펼친다. jndi 자체나 알 수 없는 lookup 은 null(그대로 둠). */
    private static String resolve(String body) {
        String lower = body.toLowerCase(Locale.ROOT);
        if (lower.startsWith("jndi:")) return null;
        if (lower.startsWith("lower:")) return body.substring(6);
        if (lower.startsWith("upper:")) return body.substring(6);
        if (body.startsWith("::-")) return body.substring(3);
        Matcher date = DATE_LITERAL.matcher(body);
        if (date.matches()) return date.group(1);
        int dflt = body.indexOf(":-"); // ${env:NOPE:-j}, ${sys:x:-n}
        if (dflt >= 0) return body.substring(dflt + 2);
        return null;
    }
}
