package com.authguard.gateway.upload;

public sealed interface StageResult {
    record Pass(byte[] bytes) implements StageResult {
    }

    record Reject(String stage, String reason) implements StageResult {
    }
}
