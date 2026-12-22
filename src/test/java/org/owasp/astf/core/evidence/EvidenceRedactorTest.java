package org.owasp.astf.core.evidence;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.astf.core.config.ScanConfig;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("Evidence redaction")
class EvidenceRedactorTest {

    private static final String TOKEN = "eyJhbGciOiJIUzI1NiJ9.primary.signature";
    private static final String SECONDARY = "secondary/token+value";
    private static final String ADMIN = "admin-token-value-99";
    private static final String API_KEY = "ak_live_0123456789";
    private static final String PASSWORD = "s3cret-Pa55";
    private static final String GATEWAY_KEY = "gw-key-abcdef";

    private static ScanConfig config() {
        ScanConfig config = new ScanConfig();
        config.setTargetUrl("https://api.example.com");
        config.setBearerToken(TOKEN);
        config.setSecondaryBearerToken(SECONDARY);
        config.setAdminToken(ADMIN);
        config.setApiKey(API_KEY);
        config.setApiKeyHeader("X-API-Key");
        config.addHeader("X-API-Key", API_KEY);
        config.setBasicAuthUsername("alice");
        config.setBasicAuthPassword(PASSWORD);
        config.addHeader("Ocp-Apim-Subscription-Key", GATEWAY_KEY);
        config.addHeader("X-Tenant", "acme");
        config.addHeader("Accept", "application/json");
        return config;
    }

    private static Exchange.Header header(String name, String value) {
        return new Exchange.Header(name, value);
    }

    private static Exchange.Body text(String text, String contentType) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        return new Exchange.Body(bytes, bytes.length, false, contentType);
    }

    private static String value(List<Exchange.Header> headers, String name) {
        return headers.stream().filter(h -> h.name().equals(name)).findFirst().orElseThrow().value();
    }

    @Test
    @DisplayName("Credential headers keep their name, and Authorization keeps its scheme")
    void credentialHeaders() {
        List<Exchange.Header> redacted = new EvidenceRedactor(config()).redactHeaders(List.of(
                header("Authorization", "Bearer " + TOKEN),
                header("Proxy-Authorization", "Basic dXNlcjpwYXNz"),
                header("X-API-Key", API_KEY),
                header("Ocp-Apim-Subscription-Key", GATEWAY_KEY),
                header("X-Tenant", "acme"),
                header("X-Auth-Token", "forged"),
                header("X-CSRF-Token", "csrf-value"),
                header("Cookie", "session=abc; theme=dark"),
                header("Set-Cookie", "session=abc; Path=/; HttpOnly"),
                header("Accept", "application/json"),
                header("WWW-Authenticate", "Bearer error=\"invalid_token\""),
                header("Content-Type", "application/json")));

        assertEquals("Bearer [REDACTED]", value(redacted, "Authorization"));
        assertEquals("Basic [REDACTED]", value(redacted, "Proxy-Authorization"));
        assertEquals("[REDACTED]", value(redacted, "X-API-Key"));
        assertEquals("[REDACTED]", value(redacted, "Ocp-Apim-Subscription-Key"));
        assertEquals("[REDACTED]", value(redacted, "X-Tenant"), "configured identity headers are redacted");
        assertEquals("[REDACTED]", value(redacted, "X-Auth-Token"));
        assertEquals("[REDACTED]", value(redacted, "X-CSRF-Token"));
        assertEquals("session=[REDACTED]; theme=[REDACTED]", value(redacted, "Cookie"));
        assertEquals("session=[REDACTED]; Path=/; HttpOnly", value(redacted, "Set-Cookie"));
        assertEquals("application/json", value(redacted, "Accept"));
        assertEquals("Bearer error=\"invalid_token\"", value(redacted, "WWW-Authenticate"),
                "a challenge is not a credential and explains why a request was rejected");
        assertEquals("application/json", value(redacted, "Content-Type"));
    }

    @Test
    @DisplayName("URLs lose token-like query parameters, user info and configured secrets")
    void urls() {
        EvidenceRedactor redactor = new EvidenceRedactor(config());

        assertEquals("https://api.example.com/cb?access_token=[REDACTED]&next=/home",
                redactor.redactUrl("https://api.example.com/cb?access_token=abc&next=/home"));
        assertEquals("https://[REDACTED]@api.example.com/",
                redactor.redactUrl("https://user:pw@api.example.com/"));
        assertEquals("https://api.example.com/items?q=[REDACTED]",
                redactor.redactUrl("https://api.example.com/items?q=" + API_KEY));
        List<Exchange.Header> location = redactor.redactHeaders(List.of(
                header("Location", "https://evil.example/?token=abc")));
        assertEquals("https://evil.example/?token=[REDACTED]", value(location, "Location"));
    }

    @Test
    @DisplayName("JSON credential keys are masked, other keys are kept")
    void jsonBodies() {
        String body = "{\"username\":\"bob\",\"password\":\"hunter2\",\"newPassword\":\"x2\","
                + "\"access_token\":\"tok\",\"client-secret\":\"cs\",\"author\":\"Jane\","
                + "\"keyword\":\"books\",\"nested\":{\"refreshToken\":\"r\"},\"count\":3}";
        Exchange.Body redacted = new EvidenceRedactor(config()).redactBody(text(body, "application/json"));
        String result = new String(redacted.bytes(), StandardCharsets.UTF_8);

        assertEquals("{\"username\":\"bob\",\"password\":\"[REDACTED]\",\"newPassword\":\"[REDACTED]\","
                + "\"access_token\":\"[REDACTED]\",\"client-secret\":\"[REDACTED]\",\"author\":\"Jane\","
                + "\"keyword\":\"books\",\"nested\":{\"refreshToken\":\"[REDACTED]\"},\"count\":3}", result);
    }

    @Test
    @DisplayName("Very long JSON string values, and values full of escapes, are redacted without a stack overflow")
    void longJsonStringValues() {
        String avatar = "A".repeat(100_000);
        String secret = "s".repeat(100_000);
        String quotes = "\\\"".repeat(30_000);
        String body = "{\"avatar\":\"" + avatar + "\",\"client_secret\":\"" + secret + "\",\"quotes\":\"" + quotes
                + "\",\"password\":\"hunter2\"}";
        Exchange.Body redacted = new EvidenceRedactor(config()).redactBody(text(body, "application/json"));

        assertEquals("{\"avatar\":\"" + avatar + "\",\"client_secret\":\"[REDACTED]\",\"quotes\":\"" + quotes
                + "\",\"password\":\"[REDACTED]\"}", new String(redacted.bytes(), StandardCharsets.UTF_8));
    }

    @Test
    @DisplayName("Form bodies lose token-like parameters")
    void formBodies() {
        Exchange.Body redacted = new EvidenceRedactor(config()).redactBody(
                text("username=bob&password=hunter2", "application/x-www-form-urlencoded"));

        assertEquals("username=bob&password=[REDACTED]", new String(redacted.bytes(), StandardCharsets.UTF_8));
    }

    @Test
    @DisplayName("Configured secrets are replaced wherever they appear, also percent-encoded and in Basic form")
    void configuredSecretsAnywhere() {
        EvidenceRedactor redactor = new EvidenceRedactor(config());
        String basic = Base64.getEncoder().encodeToString(("alice:" + PASSWORD).getBytes(StandardCharsets.ISO_8859_1));
        String body = "echo " + TOKEN + " " + SECONDARY + " " + ADMIN + " " + GATEWAY_KEY + " basic=" + basic
                + " query=secondary%2Ftoken%2Bvalue";
        String result = new String(redactor.redactBody(text(body, "text/plain")).bytes(), StandardCharsets.UTF_8);

        assertEquals("echo [REDACTED] [REDACTED] [REDACTED] [REDACTED] basic=[REDACTED] query=[REDACTED]", result);

        List<Exchange.Header> headers = redactor.redactHeaders(List.of(header("X-Echo", "token " + TOKEN)));
        assertEquals("token [REDACTED]", value(headers, "X-Echo"));
    }

    @Test
    @DisplayName("A token given as a custom Authorization header is replaced on its own too")
    void tokenFromCustomAuthorizationHeader() {
        ScanConfig config = new ScanConfig();
        config.setTargetUrl("https://api.example.com");
        config.addHeader("Authorization", "Bearer custom-header-token-123");

        String result = new String(new EvidenceRedactor(config)
                .redactBody(text("{\"echo\":\"custom-header-token-123\"}", "application/json")).bytes(),
                StandardCharsets.UTF_8);

        assertEquals("{\"echo\":\"[REDACTED]\"}", result);
    }

    @Test
    @DisplayName("Values of non-credential custom headers and short secrets are not replaced everywhere")
    void noOverRedaction() {
        ScanConfig config = config();
        config.setBasicAuthPassword("pw1");
        EvidenceRedactor redactor = new EvidenceRedactor(config);

        String result = new String(redactor.redactBody(text("acme uses pw1 here", "text/plain")).bytes(),
                StandardCharsets.UTF_8);

        assertEquals("acme uses pw1 here", result);
    }

    @Test
    @DisplayName("Secrets inside binary bodies are replaced byte for byte")
    void binaryBodies() {
        byte[] prefix = {0, 1, 2, (byte) 0xff};
        byte[] secret = TOKEN.getBytes(StandardCharsets.UTF_8);
        byte[] data = new byte[prefix.length + secret.length];
        System.arraycopy(prefix, 0, data, 0, prefix.length);
        System.arraycopy(secret, 0, data, prefix.length, secret.length);

        Exchange.Body redacted = new EvidenceRedactor(config()).redactBody(
                new Exchange.Body(data, data.length, false, "application/grpc"));

        byte[] marker = "[REDACTED]".getBytes(StandardCharsets.UTF_8);
        byte[] expected = new byte[prefix.length + marker.length];
        System.arraycopy(prefix, 0, expected, 0, prefix.length);
        System.arraycopy(marker, 0, expected, prefix.length, marker.length);
        assertArrayEquals(expected, redacted.bytes());
        assertEquals(data.length, redacted.size(), "the recorded size is the size that was sent");
    }

    @Test
    @DisplayName("A whole exchange is redacted: URL, both header sets, both bodies and the error")
    void wholeExchange() {
        Exchange exchange = new Exchange(1, "ASTF-API2-2023", "GET /x", Instant.now(), 5, "POST",
                "https://api.example.com/x?api_key=" + API_KEY,
                List.of(header("Authorization", "Bearer " + TOKEN)),
                text("{\"password\":\"" + PASSWORD + "\"}", "application/json"),
                new Exchange.Response(200, "OK", "http/1.1", List.of(header("Set-Cookie", "sid=1")),
                        text("{\"token\":\"" + TOKEN + "\"}", "application/json")),
                "timeout talking to " + TOKEN);

        Exchange redacted = new EvidenceRedactor(config()).redact(exchange);

        assertEquals("https://api.example.com/x?api_key=[REDACTED]", redacted.url());
        assertEquals("Bearer [REDACTED]", value(redacted.requestHeaders(), "Authorization"));
        assertEquals("{\"password\":\"[REDACTED]\"}",
                new String(redacted.requestBody().bytes(), StandardCharsets.UTF_8));
        assertEquals("sid=[REDACTED]", value(redacted.response().headers(), "Set-Cookie"));
        assertEquals("{\"token\":\"[REDACTED]\"}",
                new String(redacted.response().body().bytes(), StandardCharsets.UTF_8));
        assertEquals("timeout talking to [REDACTED]", redacted.error());
        assertEquals("ASTF-API2-2023", redacted.check());
        assertEquals(200, redacted.response().status());
    }
}
