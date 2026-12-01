package com.authguard.gateway.upload;

import com.authguard.gateway.config.AuthGuardProperties;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import org.springframework.stereotype.Component;

/**
 * Before(vulnerable) 대조군: 검증 없이 원본 파일명·원본 바이트 그대로 저장한다 (legacy-php-target 과 같은 동작).
 * 실험 PC 를 보호하기 위해 경로 구분자만은 제거해 지정 디렉터리 밖으로는 쓰지 않는다.
 */
@Component
public class VulnerableUploadStore {
    private final Path dir;

    public VulnerableUploadStore(AuthGuardProperties props) throws IOException {
        this.dir = Path.of(props.upload().vulnerableDir()).toAbsolutePath().normalize();
        Files.createDirectories(dir);
    }

    public Path store(String originalName, byte[] bytes) throws IOException {
        String name;
        try {
            name = Path.of(originalName == null || originalName.isBlank() ? "upload" : originalName)
                    .getFileName().toString();
        } catch (InvalidPathException e) {
            name = "upload";
        }
        Path target = dir.resolve(name).normalize();
        if (!target.getParent().equals(dir)) throw new IOException("path escaped upload dir");
        return Files.write(target, bytes);
    }
}
