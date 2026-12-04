package org.owasp.astf.core.evidence;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

/** Decides whether a captured body is text, and decodes it. Binary bodies are written as base64. */
final class BodyText {

    private static final List<String> TEXT_CONTENT_TYPE_FRAGMENTS = List.of(
            "text/", "json", "xml", "javascript", "x-www-form-urlencoded", "graphql", "yaml", "html", "csv");

    private BodyText() {
    }

    /**
     * @return the body as UTF-8 text, or null when it is binary: neither declared as a text type
     *     nor valid UTF-8 without control characters
     */
    static String decode(Exchange.Body body) {
        byte[] bytes = body.bytes();
        String contentType = body.contentType() != null ? body.contentType().toLowerCase(Locale.ROOT) : "";
        if (TEXT_CONTENT_TYPE_FRAGMENTS.stream().anyMatch(contentType::contains)) {
            return new String(bytes, StandardCharsets.UTF_8);
        }
        if (contentType.contains("grpc") || contentType.contains("protobuf")
                || contentType.contains("octet-stream")) {
            return null;
        }
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            return null;
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
                return null;
            }
        }
        return text;
    }
}
