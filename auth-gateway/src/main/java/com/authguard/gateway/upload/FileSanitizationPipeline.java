package com.authguard.gateway.upload;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;

/**
 * 4단계 파일 무력화 파이프라인 (신분증·서류 업로드용)
 *  1. 확장자 화이트리스트 + 이중 확장자/널바이트 차단   (shell.php.jpg, shell.jsp%00.png)
 *  2. 매직 바이트로 실제 타입 판별 (Tika) → 확장자와 불일치 시 거부
 *  3. 콘텐츠 스캔: &lt;?php, &lt;%, Runtime.exec 등 스크립트 시그니처 / 폴리글랏 탐지
 *  4. 재인코딩(이미지 디코드→재저장)으로 메타데이터·꼬리 페이로드 제거, 랜덤 파일명·실행 불가 저장소에 저장
 * 각 단계는 아직 뼈대(TODO)이며 하나씩 구현·테스트한다.
 */
@Component
public class FileSanitizationPipeline {
    private final Map<String, SanitizationStage> stages = new LinkedHashMap<>();

    public FileSanitizationPipeline() {
        stages.put("1-extension", todo("확장자 화이트리스트"));
        stages.put("2-magic-bytes", todo("Tika 매직 바이트 판별"));
        stages.put("3-content-scan", todo("스크립트 시그니처 스캔"));
        stages.put("4-re-encode", todo("이미지 재인코딩"));
    }

    public StageResult run(MultipartFile file) throws IOException {
        byte[] bytes = file.getBytes();
        String name = file.getOriginalFilename() == null ? "" : file.getOriginalFilename();
        for (var e : stages.entrySet()) {
            StageResult r = e.getValue().apply(name, bytes);
            if (r instanceof StageResult.Reject) return r;
            bytes = ((StageResult.Pass) r).bytes();
        }
        return new StageResult.Pass(bytes);
    }

    private static SanitizationStage todo(String what) {
        return (name, bytes) -> {
            throw new UnsupportedOperationException("TODO: " + what);
        };
    }
}
