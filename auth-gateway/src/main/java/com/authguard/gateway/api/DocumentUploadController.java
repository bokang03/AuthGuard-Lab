package com.authguard.gateway.api;

import com.authguard.gateway.config.AuthGuardProperties;
import com.authguard.gateway.risk.RiskScoreService;
import com.authguard.gateway.risk.RiskSignal;
import com.authguard.gateway.upload.FileSanitizationPipeline;
import com.authguard.gateway.upload.SanitizationResult;
import com.authguard.gateway.upload.VulnerableUploadStore;
import com.authguard.gateway.web.ClientKeyResolver;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/** 비대면 신분증·서류 업로드 API. */
@RestController
@RequestMapping("/api/documents")
public class DocumentUploadController {
    private final FileSanitizationPipeline pipeline;
    private final VulnerableUploadStore vulnerableStore;
    private final RiskScoreService risk;
    private final ClientKeyResolver clientKey;
    private final AuthGuardProperties props;

    public DocumentUploadController(FileSanitizationPipeline pipeline, VulnerableUploadStore vulnerableStore,
                                    RiskScoreService risk, ClientKeyResolver clientKey, AuthGuardProperties props) {
        this.pipeline = pipeline;
        this.vulnerableStore = vulnerableStore;
        this.risk = risk;
        this.clientKey = clientKey;
        this.props = props;
    }

    @PostMapping("/id-card")
    public ResponseEntity<Map<String, Object>> upload(@RequestParam("file") MultipartFile file, HttpServletRequest req)
            throws IOException {
        if (!props.hardened()) {
            var stored = vulnerableStore.store(file.getOriginalFilename(), file.getBytes());
            return ResponseEntity.ok(Map.of("mode", "vulnerable", "storedAs", stored.getFileName().toString()));
        }
        return switch (pipeline.run(file.getOriginalFilename(), file.getBytes())) {
            case SanitizationResult.Stored s -> ResponseEntity.ok(Map.of(
                    "mode", "hardened", "id", s.id(), "mediaType", s.mediaType(), "size", s.size(), "sha256", s.sha256()));
            case SanitizationResult.Rejected r -> {
                risk.record(clientKey.resolve(req), RiskSignal.MALICIOUS_UPLOAD);
                yield ResponseEntity.unprocessableEntity().body(Map.of("rejectedAt", r.stage().label(), "reason", r.reason()));
            }
        };
    }
}
