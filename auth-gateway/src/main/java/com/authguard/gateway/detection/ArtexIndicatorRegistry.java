package com.authguard.gateway.detection;

import com.authguard.gateway.config.AuthGuardProperties;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;

/**
 * ARTEX 지문 목록을 기동 시 한 번 읽어 메모리에 둔다.
 * 게이트웨이 앞단에서 쓸 수 있는 것은 perspective=target 행(공격 대상 쪽에서 관측되는 트래픽)뿐이다.
 * forensic 행은 ARTEX 가 실행된 호스트에서만 의미가 있어 ../artex-ko/detections/triage 스크립트로 점검한다.
 */
@Component
public class ArtexIndicatorRegistry {
    private static final Logger log = LoggerFactory.getLogger(ArtexIndicatorRegistry.class);

    private final List<ArtexIndicator> all;
    private final List<String> targetUserAgents;

    public ArtexIndicatorRegistry(ResourceLoader resourceLoader, AuthGuardProperties props) throws IOException {
        try (var in = resourceLoader.getResource(props.indicatorsPath()).getInputStream()) {
            this.all = parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
        this.targetUserAgents = all.stream()
                .filter(i -> "target".equals(i.perspective()) && "http.user-agent".equals(i.type()))
                .map(ArtexIndicator::value)
                .toList();
        log.info("Loaded {} ARTEX indicators ({} target user-agents)", all.size(), targetUserAgents.size());
    }

    public List<ArtexIndicator> all() { return all; }

    public List<String> targetUserAgents() { return targetUserAgents; }

    /** User-Agent 가 ARTEX target 지문과 일치하는지. 버전이 바뀌어도 잡도록 "이름/" 접두로 비교한다. */
    public boolean matchesUserAgent(String ua) {
        if (ua == null) return false;
        return targetUserAgents.stream().anyMatch(v -> ua.startsWith(prefixOf(v)));
    }

    private static String prefixOf(String v) {
        int slash = v.indexOf('/');
        return slash < 0 ? v : v.substring(0, slash + 1);
    }

    public static List<ArtexIndicator> parse(String csv) {
        var rows = new ArrayList<ArtexIndicator>();
        var lines = csv.split("\\R");
        for (int n = 1; n < lines.length; n++) { // 0 = header
            if (lines[n].isBlank()) continue;
            var c = splitCsvLine(lines[n]);
            if (c.size() < 7) throw new IllegalArgumentException("malformed indicator row: " + lines[n]);
            rows.add(new ArtexIndicator(c.get(0), c.get(1), c.get(2), c.get(3), c.get(4), c.get(5), c.get(6)));
        }
        return List.copyOf(rows);
    }

    /** RFC 4180 최소 구현: 큰따옴표 필드 안의 쉼표와 "" 이스케이프 처리. */
    static List<String> splitCsvLine(String line) {
        var out = new ArrayList<String>();
        var sb = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (quoted && ch == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') {
                sb.append('"');
                i++;
            } else if (ch == '"') {
                quoted = !quoted;
            } else if (ch == ',' && !quoted) {
                out.add(sb.toString());
                sb.setLength(0);
            } else {
                sb.append(ch);
            }
        }
        out.add(sb.toString());
        return out;
    }
}
