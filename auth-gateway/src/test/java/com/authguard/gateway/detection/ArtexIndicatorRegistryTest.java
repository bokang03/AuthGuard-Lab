package com.authguard.gateway.detection;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

class ArtexIndicatorRegistryTest {

    @Test
    void 번들된_지표_CSV를_모두_파싱한다() throws Exception {
        String csv = Files.readString(Path.of("src/main/resources/security/artex_indicators.csv"));
        var rows = ArtexIndicatorRegistry.parse(csv);
        assertThat(rows).hasSize(7);
        assertThat(rows).anyMatch(r -> r.id().equals("enrich-user-agent") && r.value().equals("artex-enrich/1.0"));
    }

    @Test
    void 따옴표_안의_쉼표는_필드를_나누지_않는다() {
        assertThat(ArtexIndicatorRegistry.splitCsvLine("a,b,\"x, y \"\"z\"\"\",d"))
                .isEqualTo(List.of("a", "b", "x, y \"z\"", "d"));
    }
}
