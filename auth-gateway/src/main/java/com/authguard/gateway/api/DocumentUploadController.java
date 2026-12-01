package com.authguard.gateway.api;

import com.authguard.gateway.config.AuthGuardProperties;
import com.authguard.gateway.risk.RiskScoreService;
import com.authguard.gateway.risk.RiskSignal;
import com.authguard.gateway.upload.FileSanitizationPipeline;
import com.authguard.gateway.upload.StageResult;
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
    private final RiskScoreService risk;
    private final AuthGuardProperties props;

    public DocumentUploadController(FileSanitizationPipeline pipeline, RiskScoreService risk, AuthGuardProperties props) {
        this.pipeline = pipeline;
        this.risk = risk;
        this.props = props;
    }

    @PostMapping("/id-card")
    public ResponseEntity<Map<String, Object>> upload(@RequestParam("file") MultipartFile file, HttpServletRequest req)
            throws IOException {
        if (!props.hardened()) {
            // TODO: Before 모드 취약 저장 재현 (legacy-php-target 과 같은 동작)
            return ResponseEntity.ok(Map.of("mode", "before"));
        }
        StageResult r = pipeline.run(file);
        if (r instanceof StageResult.Reject reject) {
            risk.record(req.getRemoteAddr(), RiskSignal.MALICIOUS_UPLOAD);
            return ResponseEntity.unprocessableEntity().body(Map.of("rejectedAt", reject.stage()));
        }
        return ResponseEntity.ok(Map.of("stored", true)); // TODO: 실행 불가 저장소에 랜덤 이름으로 저장
    }
}
