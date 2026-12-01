package com.authguard.gateway.upload;

import com.authguard.gateway.config.AuthGuardProperties;
import com.authguard.gateway.upload.SanitizationResult.Rejected;
import com.authguard.gateway.upload.SanitizationResult.Stage;
import com.authguard.gateway.upload.SanitizationResult.Stored;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import org.apache.tika.Tika;
import org.springframework.stereotype.Component;

/**
 * 4단계 파일 무력화 파이프라인 (비대면 신분증·서류 업로드)
 * <ol>
 *   <li>검증: 파일명(널바이트·경로·이중 확장자·실행형 확장자) + 확장자 화이트리스트 + 매직 바이트(Tika) 일치</li>
 *   <li>리인코딩: ImageIO 로 픽셀만 디코드해 새 이미지로 다시 인코딩 → EXIF·코멘트·EOI 뒤 꼬리 페이로드(폴리글롯) 제거</li>
 *   <li>난수화: 원본 파일명을 버리고 UUID 이름 + 판별된 타입의 확장자만 부여</li>
 *   <li>격리 저장: 웹 루트 밖 격리 디렉터리에 실행 권한 없이(rw-------) 저장</li>
 * </ol>
 * 원본 바이트는 어디에도 저장하지 않는다.
 */
@Component
public class FileSanitizationPipeline {

    /** 허용 확장자 → 매직 바이트로 판별돼야 하는 MIME 타입과 리인코딩 포맷. */
    private static final Map<String, String> ALLOWED = Map.of(
            "jpg", "image/jpeg",
            "jpeg", "image/jpeg",
            "png", "image/png");

    private static final Map<String, String> FORMAT_BY_MIME = Map.of(
            "image/jpeg", "jpg",
            "image/png", "png");

    /** 파일명 어느 위치에 있어도 거부하는 실행형 확장자 (shell.php.jpg, shell.jsp.png 등). */
    private static final Set<String> EXECUTABLE = Set.of(
            "php", "php3", "php4", "php5", "php7", "phtml", "phar", "pht", "phps",
            "jsp", "jspx", "jsw", "jsv", "jspf", "war",
            "asp", "aspx", "ascx", "ashx", "asmx", "cer",
            "cgi", "pl", "py", "rb", "sh", "bash", "exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "htaccess", "svg", "html", "htm");

    private static final int MAX_NAME_LENGTH = 255;

    private final Tika tika = new Tika();
    private final Path quarantineDir;
    private final long maxPixels;

    public FileSanitizationPipeline(AuthGuardProperties props) throws IOException {
        this.quarantineDir = Path.of(props.upload().quarantineDir()).toAbsolutePath().normalize();
        this.maxPixels = props.upload().maxPixels();
        Files.createDirectories(quarantineDir);
    }

    public Path quarantineDir() {
        return quarantineDir;
    }

    public SanitizationResult run(String originalName, byte[] bytes) {
        // 1. 검증
        String nameProblem = validateName(originalName);
        if (nameProblem != null) return new Rejected(Stage.VALIDATE, nameProblem);
        String ext = extensionOf(originalName);
        String expectedMime = ALLOWED.get(ext);
        if (expectedMime == null) return new Rejected(Stage.VALIDATE, "extension not allowed: " + ext);
        if (bytes == null || bytes.length == 0) return new Rejected(Stage.VALIDATE, "empty file");
        String detected = tika.detect(bytes);
        if (!expectedMime.equals(detected)) {
            return new Rejected(Stage.VALIDATE, "magic bytes " + detected + " do not match ." + ext);
        }

        // 2. 리인코딩
        byte[] clean;
        try {
            clean = reEncode(bytes, FORMAT_BY_MIME.get(detected));
        } catch (IOException | RuntimeException e) {
            return new Rejected(Stage.RE_ENCODE, "not a decodable image: " + e.getMessage());
        }

        // 3. 난수화
        String id = UUID.randomUUID().toString();
        String storedName = id + "." + FORMAT_BY_MIME.get(detected);

        // 4. 비실행 격리 저장
        try {
            Path target = quarantineDir.resolve(storedName).normalize();
            if (!target.getParent().equals(quarantineDir)) {
                return new Rejected(Stage.STORE, "path escaped quarantine");
            }
            writeNonExecutable(target, clean);
            return new Stored(id, target, detected, clean.length, sha256(clean));
        } catch (IOException e) {
            return new Rejected(Stage.STORE, "store failed: " + e.getMessage());
        }
    }

    /** 문제 없으면 null, 있으면 사유. */
    static String validateName(String name) {
        if (name == null || name.isBlank()) return "missing filename";
        if (name.length() > MAX_NAME_LENGTH) return "filename too long";
        if (name.indexOf('\0') >= 0 || name.toLowerCase(Locale.ROOT).contains("%00")) return "null byte in filename";
        if (name.contains("/") || name.contains("\\") || name.contains("..")) return "path characters in filename";
        if (name.chars().anyMatch(Character::isISOControl)) return "control characters in filename";
        String[] parts = name.toLowerCase(Locale.ROOT).trim().split("\\.");
        if (parts.length < 2) return "no extension";
        for (int i = 1; i < parts.length; i++) {
            // "shell.php .jpg", "shell.php::$data" 같은 변형도 잡도록 공백·콜론 이후는 잘라서 비교
            String p = parts[i].strip().split("[\\s:;]")[0];
            if (EXECUTABLE.contains(p)) return "executable extension in filename: ." + p;
        }
        return null;
    }

    static String extensionOf(String name) {
        int dot = name.lastIndexOf('.');
        return dot < 0 ? "" : name.substring(dot + 1).strip().toLowerCase(Locale.ROOT);
    }

    private byte[] reEncode(byte[] bytes, String format) throws IOException {
        checkDimensions(bytes);
        BufferedImage decoded = ImageIO.read(new ByteArrayInputStream(bytes));
        if (decoded == null) throw new IOException("no ImageIO reader");
        // 새 래스터에 픽셀만 그린다 (팔레트·메타데이터·알파 등 원본 구조를 끌고 오지 않도록)
        int type = "png".equals(format) ? BufferedImage.TYPE_INT_ARGB : BufferedImage.TYPE_INT_RGB;
        BufferedImage fresh = new BufferedImage(decoded.getWidth(), decoded.getHeight(), type);
        Graphics2D g = fresh.createGraphics();
        try {
            g.drawImage(decoded, 0, 0, null);
        } finally {
            g.dispose();
        }
        var out = new ByteArrayOutputStream();
        if (!ImageIO.write(fresh, format, out)) throw new IOException("no ImageIO writer for " + format);
        return out.toByteArray();
    }

    /** 헤더만 읽어 픽셀 수를 확인 (디컴프레션 폭탄 방지). */
    private void checkDimensions(byte[] bytes) throws IOException {
        try (ImageInputStream in = ImageIO.createImageInputStream(new ByteArrayInputStream(bytes))) {
            Iterator<ImageReader> readers = ImageIO.getImageReaders(in);
            if (!readers.hasNext()) throw new IOException("no ImageIO reader");
            ImageReader reader = readers.next();
            try {
                reader.setInput(in);
                long pixels = (long) reader.getWidth(0) * reader.getHeight(0);
                if (pixels <= 0 || pixels > maxPixels) throw new IOException("image too large: " + pixels + " px");
            } finally {
                reader.dispose();
            }
        }
    }

    private static void writeNonExecutable(Path target, byte[] data) throws IOException {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.createFile(target, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            Files.write(target, data, StandardOpenOption.TRUNCATE_EXISTING);
        } else {
            Files.write(target, data, StandardOpenOption.CREATE_NEW);
            target.toFile().setExecutable(false, false);
        }
    }

    private static String sha256(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
