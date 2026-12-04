package org.owasp.astf.core.evidence;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.astf.core.config.ScanConfig;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

@DisplayName("Evidence log files")
class EvidenceLogTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String TOKEN = "primary-token-0123456789";

    @TempDir
    Path dir;

    private ScanConfig config(boolean jsonLines, boolean har) {
        ScanConfig config = new ScanConfig();
        config.setTargetUrl("https://api.example.com");
        config.setBearerToken(TOKEN);
        if (jsonLines) {
            config.setEvidenceLogFile(dir.resolve("evidence.jsonl").toString());
        }
        if (har) {
            config.setEvidenceHarFile(dir.resolve("evidence.har").toString());
        }
        return config;
    }

    private static Exchange.Body text(String text, String contentType) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        return new Exchange.Body(bytes, bytes.length, false, contentType);
    }

    private static Exchange success() {
        return new Exchange(7, "ASTF-API2-2023", "POST /api/login", Instant.parse("2026-01-02T03:04:05.678Z"), 12,
                "POST", "https://api.example.com/api/login?next=%2Fhome&debug",
                List.of(new Exchange.Header("Authorization", "Bearer " + TOKEN),
                        new Exchange.Header("Content-Type", "application/json")),
                text("{\"user\":\"bob\"}", "application/json"),
                new Exchange.Response(302, "Found", "http/1.1",
                        List.of(new Exchange.Header("Location", "/home"),
                                new Exchange.Header("Content-Type", "text/plain")),
                        text("moved", "text/plain")),
                null);
    }

    private static Exchange failure() {
        return new Exchange(8, "discovery", null, Instant.parse("2026-01-02T03:04:06Z"), 30000,
                "GET", "https://api.example.com/slow", List.of(), null, null,
                "SocketTimeoutException: timeout");
    }

    private List<JsonNode> jsonLines() throws IOException {
        return Files.readAllLines(dir.resolve("evidence.jsonl")).stream().map(line -> {
            try {
                return MAPPER.readTree(line);
            } catch (IOException e) {
                throw new AssertionError("not JSON: " + line, e);
            }
        }).toList();
    }

    @Test
    @DisplayName("Nothing is opened when no evidence file is configured")
    void notRequested() throws IOException {
        assertFalse(EvidenceLog.isRequested(config(false, false)));
        assertNull(EvidenceLog.open(config(false, false)));
    }

    @Test
    @DisplayName("JSON Lines: one object per exchange with check, endpoint, request, response and error")
    void jsonLinesFormat() throws IOException {
        try (EvidenceLog log = EvidenceLog.open(config(true, false))) {
            log.record(success());
            log.record(failure());
            assertEquals(2, log.getRecordedCount());
        }

        List<JsonNode> lines = jsonLines();
        assertEquals(2, lines.size());
        JsonNode first = lines.get(0);
        assertEquals(1, first.get("seq").asLong());
        assertEquals(7, first.get("call").asLong());
        assertEquals("ASTF-API2-2023", first.get("check").asText());
        assertEquals("POST /api/login", first.get("endpoint").asText());
        assertEquals("2026-01-02T03:04:05.678Z", first.get("started").asText());
        assertEquals(12, first.get("durationMs").asLong());
        assertEquals("POST", first.at("/request/method").asText());
        assertEquals("Bearer [REDACTED]", first.at("/request/headers/0/value").asText());
        assertEquals("{\"user\":\"bob\"}", first.at("/request/body/text").asText());
        assertEquals(14, first.at("/request/body/size").asLong());
        assertFalse(first.at("/request/body/truncated").asBoolean());
        assertEquals(302, first.at("/response/status").asInt());
        assertEquals("moved", first.at("/response/body/text").asText());
        assertFalse(first.has("error"));

        JsonNode second = lines.get(1);
        assertEquals(2, second.get("seq").asLong());
        assertTrue(second.get("endpoint").isNull());
        assertFalse(second.has("response"), "a request that got no response has no response object");
        assertFalse(second.get("request").has("body"));
        assertEquals("SocketTimeoutException: timeout", second.get("error").asText());
    }

    @Test
    @DisplayName("Binary bodies are base64 and truncation is flagged")
    void binaryAndTruncatedBodies() throws IOException {
        byte[] binary = {0, 1, 2, 3, (byte) 0xfe};
        Exchange exchange = new Exchange(1, "ASTF-GRPC", null, Instant.now(), 1, "POST", "http://h/svc",
                List.of(), new Exchange.Body(binary, binary.length, false, "application/grpc"),
                new Exchange.Response(200, "", "h2", List.of(),
                        new Exchange.Body("x".repeat(10).getBytes(StandardCharsets.UTF_8), -1, true, "text/plain")),
                null);
        try (EvidenceLog log = EvidenceLog.open(config(true, false))) {
            log.record(exchange);
        }

        JsonNode line = jsonLines().get(0);
        assertEquals(Base64.getEncoder().encodeToString(binary), line.at("/request/body/text").asText());
        assertEquals("base64", line.at("/request/body/encoding").asText());
        assertTrue(line.at("/response/body/truncated").asBoolean());
        assertFalse(line.at("/response/body").has("size"), "an unknown full size is left out");
    }

    @Test
    @DisplayName("HAR: a valid HAR 1.2 document with one entry per exchange")
    void harFormat() throws IOException {
        try (EvidenceLog log = EvidenceLog.open(config(false, true))) {
            log.record(success());
            log.record(failure());
        }

        JsonNode har = MAPPER.readTree(dir.resolve("evidence.har").toFile());
        assertEquals("1.2", har.at("/log/version").asText());
        assertEquals("OWASP API Security Testing Framework", har.at("/log/creator/name").asText());
        JsonNode entries = har.at("/log/entries");
        assertEquals(2, entries.size());

        JsonNode ok = entries.get(0);
        assertEquals("2026-01-02T03:04:05.678Z", ok.get("startedDateTime").asText());
        assertEquals(12, ok.get("time").asLong());
        assertEquals("HTTP/1.1", ok.at("/request/httpVersion").asText());
        assertEquals("Bearer [REDACTED]", ok.at("/request/headers/0/value").asText());
        assertEquals("next", ok.at("/request/queryString/0/name").asText());
        assertEquals("/home", ok.at("/request/queryString/0/value").asText());
        assertEquals("debug", ok.at("/request/queryString/1/name").asText());
        assertEquals("application/json", ok.at("/request/postData/mimeType").asText());
        assertEquals("{\"user\":\"bob\"}", ok.at("/request/postData/text").asText());
        assertEquals(302, ok.at("/response/status").asInt());
        assertEquals("Found", ok.at("/response/statusText").asText());
        assertEquals("/home", ok.at("/response/redirectURL").asText());
        assertEquals("moved", ok.at("/response/content/text").asText());
        assertEquals(5, ok.at("/response/content/size").asLong());
        assertTrue(ok.get("cache").isObject());
        assertEquals(12, ok.at("/timings/wait").asLong());
        assertEquals("ASTF-API2-2023", ok.get("_check").asText());
        assertEquals("POST /api/login", ok.get("_endpoint").asText());
        assertEquals(7, ok.get("_call").asLong());
        for (String field : List.of("cookies", "headers")) {
            assertTrue(ok.get("request").get(field).isArray(), field);
            assertTrue(ok.get("response").get(field).isArray(), field);
        }

        JsonNode failed = entries.get(1);
        assertEquals(0, failed.at("/response/status").asInt());
        assertEquals("SocketTimeoutException: timeout", failed.at("/response/_error").asText());
        assertEquals(0, failed.at("/response/content/size").asInt());
        assertFalse(failed.get("request").has("postData"));
    }

    @Test
    @DisplayName("An empty HAR is still a valid document")
    void emptyHar() throws IOException {
        EvidenceLog.open(config(false, true)).close();

        JsonNode har = MAPPER.readTree(dir.resolve("evidence.har").toFile());
        assertEquals(0, har.at("/log/entries").size());
    }

    @Test
    @DisplayName("Both files get the same exchanges, and none of the configured secrets")
    void bothFilesWithoutSecrets() throws IOException {
        try (EvidenceLog log = EvidenceLog.open(config(true, true))) {
            log.record(success());
        }

        for (String name : List.of("evidence.jsonl", "evidence.har")) {
            String content = Files.readString(dir.resolve(name));
            assertTrue(content.contains("ASTF-API2-2023"), name);
            assertFalse(content.contains(TOKEN), name + " must not contain the bearer token");
        }
    }

    @Test
    @DisplayName("--evidence-include-secrets writes secrets as sent")
    void includeSecrets() throws IOException {
        ScanConfig config = config(true, false);
        config.setEvidenceIncludeSecrets(true);
        try (EvidenceLog log = EvidenceLog.open(config)) {
            log.record(success());
        }

        assertTrue(Files.readString(dir.resolve("evidence.jsonl")).contains("Bearer " + TOKEN));
    }

    @Test
    @DisplayName("Exchanges recorded after close are dropped, and close is idempotent")
    void recordAfterClose() throws IOException {
        EvidenceLog log = EvidenceLog.open(config(true, true));
        log.record(success());
        log.close();
        log.record(failure());
        log.close();

        assertEquals(1, jsonLines().size());
        assertEquals(1, MAPPER.readTree(dir.resolve("evidence.har").toFile()).at("/log/entries").size());
    }

    @Test
    @DisplayName("Files are readable by their owner only, and an existing symlink is replaced, not followed")
    void ownerOnlyAndSymlinkReplaced() throws IOException {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        Path target = dir.resolve("elsewhere.txt");
        Files.writeString(target, "keep me");
        Files.createSymbolicLink(dir.resolve("evidence.jsonl"), target);
        Files.writeString(dir.resolve("evidence.har"), "old");
        Files.setPosixFilePermissions(dir.resolve("evidence.har"), PosixFilePermissions.fromString("rw-r--r--"));

        try (EvidenceLog log = EvidenceLog.open(config(true, true))) {
            log.record(success());
        }

        assertEquals("keep me", Files.readString(target), "the symlink target must not be written");
        assertFalse(Files.isSymbolicLink(dir.resolve("evidence.jsonl")));
        for (String name : List.of("evidence.jsonl", "evidence.har")) {
            assertEquals("rw-------",
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(dir.resolve(name))), name);
        }
    }

    @Test
    @DisplayName("A file that cannot be created fails open, and closes the files already opened")
    void openFailure() throws IOException {
        ScanConfig config = config(true, false);
        config.setEvidenceHarFile(dir.resolve("missing-dir").resolve("evidence.har").toString());
        assertThrows(IOException.class, () -> EvidenceLog.open(config));

        ScanConfig directory = config(false, false);
        directory.setEvidenceLogFile(dir.toString());
        IOException e = assertThrows(IOException.class, () -> EvidenceLog.open(directory));
        assertTrue(e.getMessage().contains("directory"), e.getMessage());
    }

    @Test
    @DisplayName("Attribution applies to the current thread and is restored when the scope closes")
    void attribution() throws Exception {
        assertNull(EvidenceLog.currentSource());
        try (EvidenceLog.Attribution outer = EvidenceLog.attribute("discovery", null)) {
            assertEquals(new EvidenceLog.Source("discovery", null), EvidenceLog.currentSource());
            try (EvidenceLog.Attribution inner = EvidenceLog.attribute("ASTF-API1-2023", "GET /a")) {
                assertEquals("ASTF-API1-2023", EvidenceLog.currentSource().check());
                EvidenceLog.Source[] seen = new EvidenceLog.Source[1];
                Thread other = new Thread(() -> seen[0] = EvidenceLog.currentSource());
                other.start();
                other.join();
                assertNull(seen[0], "another thread has its own attribution");
            }
            assertEquals("discovery", EvidenceLog.currentSource().check());
        }
        assertNull(EvidenceLog.currentSource());
    }

    @Test
    @DisplayName("Concurrent records are written as whole lines with unique sequence numbers")
    void concurrentRecords() throws Exception {
        try (EvidenceLog log = EvidenceLog.open(config(true, true))) {
            Thread[] threads = new Thread[8];
            for (int t = 0; t < threads.length; t++) {
                threads[t] = Thread.ofVirtual().start(() -> {
                    for (int i = 0; i < 50; i++) {
                        log.record(success());
                    }
                });
            }
            for (Thread thread : threads) {
                thread.join();
            }
        }

        List<JsonNode> lines = jsonLines();
        assertEquals(400, lines.size());
        long[] seqs = lines.stream().mapToLong(l -> l.get("seq").asLong()).sorted().toArray();
        long[] expected = new long[400];
        Arrays.setAll(expected, i -> i + 1);
        assertTrue(Arrays.equals(expected, seqs));
        assertEquals(400, MAPPER.readTree(dir.resolve("evidence.har").toFile()).at("/log/entries").size());
    }
}
