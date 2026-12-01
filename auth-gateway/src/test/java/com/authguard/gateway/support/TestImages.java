package com.authguard.gateway.support;

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import javax.imageio.ImageIO;

public final class TestImages {
    public static final String MARKER = "AUTHGUARD_WEBSHELL_EXECUTED";
    /**
     * 실험용 무해 웹쉘: 실행되면 마커만 출력한다. system($_GET[..]) 같은 실제 명령 실행 코드는 넣지 않는다
     * (백신이 테스트 중 파일을 격리해 테스트가 흔들리는 것도 막기 위함).
     */
    public static final String WEBSHELL = "<?php echo '" + MARKER + "'; ?>";

    private TestImages() {
    }

    public static byte[] image(String format, int w, int h) {
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setColor(new Color(30, 90, 160));
        g.fillRect(0, 0, w, h);
        g.setColor(Color.WHITE);
        g.drawString("ID", 4, h / 2);
        g.dispose();
        try {
            var out = new ByteArrayOutputStream();
            ImageIO.write(img, format, out);
            return out.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** 정상 JPEG(EOI 까지) 뒤에 PHP 웹쉘을 붙인 폴리글롯. 이미지 뷰어는 정상으로 열고 PHP 는 꼬리를 실행한다. */
    public static byte[] jpegPolyglot() {
        return concat(image("jpg", 64, 48), WEBSHELL.getBytes(StandardCharsets.US_ASCII));
    }

    /** JPEG COM(코멘트) 세그먼트 안에 웹쉘을 숨긴 폴리글롯 (SOI 바로 뒤에 삽입). */
    public static byte[] jpegWithCommentShell() {
        byte[] jpg = image("jpg", 64, 48);
        byte[] payload = WEBSHELL.getBytes(StandardCharsets.US_ASCII);
        int len = payload.length + 2;
        byte[] com = new byte[4 + payload.length];
        com[0] = (byte) 0xFF;
        com[1] = (byte) 0xFE;
        com[2] = (byte) (len >> 8);
        com[3] = (byte) len;
        System.arraycopy(payload, 0, com, 4, payload.length);
        byte[] out = new byte[jpg.length + com.length];
        System.arraycopy(jpg, 0, out, 0, 2);
        System.arraycopy(com, 0, out, 2, com.length);
        System.arraycopy(jpg, 2, out, 2 + com.length, jpg.length - 2);
        return out;
    }

    public static boolean contains(byte[] haystack, String needle) {
        return new String(haystack, StandardCharsets.ISO_8859_1).contains(needle);
    }

    public static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
