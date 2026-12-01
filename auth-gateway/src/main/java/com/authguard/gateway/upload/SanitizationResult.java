package com.authguard.gateway.upload;

import java.nio.file.Path;

/** 파일 무력화 파이프라인 결과. */
public sealed interface SanitizationResult {

    /** 모든 단계를 통과해 리인코딩된 사본이 격리 저장소에 저장됨. 원본 바이트는 저장하지 않는다. */
    record Stored(String id, Path path, String mediaType, long size, String sha256) implements SanitizationResult {
    }

    /** stage 단계에서 거부됨. */
    record Rejected(Stage stage, String reason) implements SanitizationResult {
    }

    enum Stage {
        VALIDATE("1-validate"),
        RE_ENCODE("2-re-encode"),
        RANDOMIZE("3-randomize"),
        STORE("4-store");

        private final String label;

        Stage(String label) { this.label = label; }

        public String label() { return label; }
    }
}
