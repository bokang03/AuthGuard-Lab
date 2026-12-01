package com.authguard.gateway.upload;

/** 파이프라인 한 단계. 앞 단계의 출력 바이트를 받아 통과/거부한다. */
@FunctionalInterface
public interface SanitizationStage {
    StageResult apply(String fileName, byte[] bytes);
}
