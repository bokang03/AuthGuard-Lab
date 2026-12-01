package com.authguard.gateway.detection;

/** artex_indicators.csv 한 행. 열 구성은 upstream detections/indicators/README 를 따른다. */
public record ArtexIndicator(
        String id,
        String type,
        String value,
        String perspective,
        String source,
        String rule,
        String description) {
}
