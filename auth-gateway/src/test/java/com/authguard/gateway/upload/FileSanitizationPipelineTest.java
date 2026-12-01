package com.authguard.gateway.upload;

import static com.authguard.gateway.support.TestImages.MARKER;
import static com.authguard.gateway.support.TestImages.WEBSHELL;
import static org.assertj.core.api.Assertions.assertThat;

import com.authguard.gateway.config.AuthGuardProperties;
import com.authguard.gateway.support.TestImages;
import com.authguard.gateway.upload.SanitizationResult.Rejected;
import com.authguard.gateway.upload.SanitizationResult.Stage;
import com.authguard.gateway.upload.SanitizationResult.Stored;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Arrays;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class FileSanitizationPipelineTest {

    @TempDir
    Path tmp;

    FileSanitizationPipeline pipeline;

    @BeforeEach
    void setUp() throws Exception {
        pipeline = pipeline(40_000_000);
    }

    private FileSanitizationPipeline pipeline(long maxPixels) throws Exception {
        var props = new AuthGuardProperties(true, "classpath:security/artex_indicators.csv", false,
                new AuthGuardProperties.Risk(40, 80, 600), new AuthGuardProperties.Recon(60, 20),
                new AuthGuardProperties.Upload(tmp.resolve("quarantine").toString(), tmp.resolve("vuln").toString(), maxPixels));
        return new FileSanitizationPipeline(props);
    }

    @Test
    void 폴리글롯_JPEG_꼬리의_웹쉘이_리인코딩으로_제거된다() throws Exception {
        byte[] polyglot = TestImages.jpegPolyglot();
        assertThat(TestImages.contains(polyglot, MARKER)).as("전제: 입력에 마커가 있음").isTrue();

        var result = pipeline.run("id-card.jpg", polyglot);

        assertThat(result).isInstanceOf(Stored.class);
        Stored s = (Stored) result;
        byte[] stored = Files.readAllBytes(s.path());
        assertThat(TestImages.contains(stored, MARKER)).isFalse();
        assertThat(TestImages.contains(stored, "<?php")).isFalse();
        assertThat(Arrays.equals(stored, polyglot)).isFalse();
        // 여전히 같은 크기의 정상 이미지
        var img = ImageIO.read(new ByteArrayInputStream(stored));
        assertThat(img.getWidth()).isEqualTo(64);
        assertThat(img.getHeight()).isEqualTo(48);
        assertThat(s.mediaType()).isEqualTo("image/jpeg");
    }

    @Test
    void JPEG_코멘트_세그먼트에_숨긴_웹쉘도_제거된다() throws Exception {
        byte[] input = TestImages.jpegWithCommentShell();
        assertThat(ImageIO.read(new ByteArrayInputStream(input))).as("전제: 정상 이미지로 열림").isNotNull();

        var s = (Stored) pipeline.run("scan.jpeg", input);

        assertThat(TestImages.contains(Files.readAllBytes(s.path()), MARKER)).isFalse();
    }

    @Test
    void 저장_파일은_UUID_이름으로_격리_디렉터리에_실행권한_없이_저장된다() throws Exception {
        var s = (Stored) pipeline.run("../../홍길동 신분증.jpg".replace("../../", ""), TestImages.image("jpg", 20, 20));

        assertThat(s.path().getParent()).isEqualTo(pipeline.quarantineDir());
        assertThat(s.path().getFileName().toString()).matches("[0-9a-f-]{36}\\.jpg").isEqualTo(s.id() + ".jpg");
        // 실행 권한은 POSIX 파일시스템에서만 검사한다. Windows 는 실행 비트가 없어 isExecutable 이 항상 true 를 돌려준다
        // (Windows 에서는 웹 루트 밖 격리 경로 + 확장자 고정(.jpg/.png)이 실행을 막는다).
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            assertThat(Files.isExecutable(s.path())).isFalse();
            assertThat(Files.getPosixFilePermissions(s.path()))
                    .containsExactlyInAnyOrder(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
        }
        assertThat(s.sha256()).hasSize(64);
    }

    @Test
    void PNG_도_리인코딩되어_저장된다() throws Exception {
        byte[] png = TestImages.concat(TestImages.image("png", 30, 30), WEBSHELL.getBytes(StandardCharsets.US_ASCII));
        var s = (Stored) pipeline.run("selfie.png", png);
        assertThat(s.mediaType()).isEqualTo("image/png");
        assertThat(TestImages.contains(Files.readAllBytes(s.path()), MARKER)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"shell.php", "shell.php.jpg", "shell.jsp.png", "SHELL.PhP.jpg", "shell.phtml.jpeg",
            "shell.php .jpg", "a.jsp;.jpg", "id.gif", "noext", "../id.jpg", "dir\\id.jpg", "id%00.php.jpg", ".htaccess.jpg"})
    void 위험한_파일명은_검증_단계에서_거부된다(String name) {
        var r = pipeline.run(name, TestImages.image("jpg", 10, 10));
        assertThat(r).isInstanceOfSatisfying(Rejected.class, x -> assertThat(x.stage()).isEqualTo(Stage.VALIDATE));
    }

    @Test
    void 확장자만_jpg_인_PHP_스크립트는_매직바이트에서_거부된다() {
        var r = pipeline.run("id.jpg", WEBSHELL.getBytes(StandardCharsets.US_ASCII));
        assertThat(r).isInstanceOfSatisfying(Rejected.class, x -> {
            assertThat(x.stage()).isEqualTo(Stage.VALIDATE);
            assertThat(x.reason()).contains("magic bytes");
        });
    }

    @Test
    void 확장자와_실제_타입이_다르면_거부된다() {
        var r = pipeline.run("id.jpg", TestImages.image("png", 10, 10));
        assertThat(r).isInstanceOfSatisfying(Rejected.class, x -> assertThat(x.stage()).isEqualTo(Stage.VALIDATE));
    }

    @Test
    void 헤더만_JPEG_인_깨진_파일은_리인코딩에서_거부된다() {
        byte[] broken = TestImages.concat(new byte[] {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE0},
                WEBSHELL.getBytes(StandardCharsets.US_ASCII));
        var r = pipeline.run("id.jpg", broken);
        assertThat(r).isInstanceOfSatisfying(Rejected.class, x -> assertThat(x.stage()).isEqualTo(Stage.RE_ENCODE));
    }

    @Test
    void 픽셀_수가_한도를_넘으면_디코드하지_않고_거부한다() throws Exception {
        var small = pipeline(100);
        var r = small.run("id.jpg", TestImages.image("jpg", 20, 20));
        assertThat(r).isInstanceOfSatisfying(Rejected.class, x -> {
            assertThat(x.stage()).isEqualTo(Stage.RE_ENCODE);
            assertThat(x.reason()).contains("too large");
        });
    }

    @Test
    void 거부되면_격리_디렉터리에_아무것도_남지_않는다() throws Exception {
        pipeline.run("shell.php.jpg", TestImages.jpegPolyglot());
        pipeline.run("id.jpg", WEBSHELL.getBytes(StandardCharsets.US_ASCII));
        try (var files = Files.list(pipeline.quarantineDir())) {
            assertThat(files).isEmpty();
        }
    }
}
