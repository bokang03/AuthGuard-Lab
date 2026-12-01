package com.authguard.gateway.jndi;

import com.authguard.gateway.config.AuthGuardProperties;
import com.authguard.gateway.risk.RiskScoreService;
import com.authguard.gateway.risk.RiskSignal;
import com.authguard.gateway.web.ClientKeyResolver;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Collections;
import java.util.Locale;
import java.util.stream.Stream;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 헤더·URI·쿼리·폼 파라미터와 JSON/텍스트 본문(최대 64KB)을 정규화해 JNDI lookup 이 있으면 400 으로 거부한다.
 * multipart 업로드 본문은 FileSanitizationPipeline 이 맡으므로 여기서는 파일 내용을 보지 않는다.
 */
@Component
public class JndiNormalizationFilter extends OncePerRequestFilter {
    private static final int MAX_BODY = 64 * 1024;

    private final AuthGuardProperties props;
    private final RiskScoreService risk;
    private final ClientKeyResolver clientKey;

    public JndiNormalizationFilter(AuthGuardProperties props, RiskScoreService risk, ClientKeyResolver clientKey) {
        this.props = props;
        this.risk = risk;
        this.clientKey = clientKey;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if (!props.hardened()) {
            chain.doFilter(req, res);
            return;
        }
        HttpServletRequest effective = req;
        String body = "";
        if (isTextBody(req)) {
            byte[] bytes = req.getInputStream().readNBytes(MAX_BODY + 1);
            if (bytes.length > MAX_BODY) {
                res.sendError(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE, "body too large");
                return;
            }
            var cached = new CachedBodyRequest(req, bytes);
            body = cached.bodyAsString();
            effective = cached;
        }
        if (containsJndi(effective, body)) {
            risk.record(clientKey.resolve(req), RiskSignal.JNDI_PAYLOAD);
            res.sendError(HttpServletResponse.SC_BAD_REQUEST, "rejected");
            return;
        }
        chain.doFilter(effective, res);
    }

    private static boolean isTextBody(HttpServletRequest req) {
        String ct = req.getContentType();
        if (ct == null) return false;
        ct = ct.toLowerCase(Locale.ROOT);
        return ct.startsWith("application/json") || ct.startsWith("text/") || ct.contains("+json")
                || ct.startsWith("application/xml");
    }

    private static boolean containsJndi(HttpServletRequest req, String body) {
        Stream<String> headers = Collections.list(req.getHeaderNames()).stream()
                .flatMap(h -> Stream.concat(Stream.of(h), Collections.list(req.getHeaders(h)).stream()));
        // 폼(urlencoded) 파라미터는 getParameterMap 으로, JSON 은 body 로 검사. multipart 는 파트 이름만.
        Stream<String> params = isMultipart(req) ? Stream.empty()
                : req.getParameterMap().entrySet().stream()
                        .flatMap(e -> Stream.concat(Stream.of(e.getKey()), Stream.of(e.getValue())));
        Stream<String> rest = Stream.of(req.getRequestURI(), req.getQueryString(), body);
        return Stream.of(headers, params, rest).flatMap(s -> s).anyMatch(JndiNormalizer::isMalicious);
    }

    private static boolean isMultipart(HttpServletRequest req) {
        String ct = req.getContentType();
        return ct != null && ct.toLowerCase(Locale.ROOT).startsWith("multipart/");
    }
}
