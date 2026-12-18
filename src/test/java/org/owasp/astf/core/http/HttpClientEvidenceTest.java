package org.owasp.astf.core.http;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.evidence.EvidenceLog;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import okhttp3.OkHttpClient;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.SocketPolicy;
import okio.Buffer;
import okio.BufferedSink;
import okio.GzipSink;
import okio.Okio;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * Evidence recorded through the real HTTP client: every hop as it was sent on the wire, with the
 * check that sent it, and without the configured secrets.
 */
@DisplayName("HttpClient evidence log (wire level)")
class HttpClientEvidenceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String TOKEN = "primary-token-0123456789";
    private static final String SECONDARY = "secondary-token-9876543210";
    private static final String API_KEY = "api-key-abcdefghij";
    private static final String PASSWORD = "basic-password-xyz";

    @TempDir
    Path dir;

    private MockWebServer server;
    private final List<MockWebServer> otherServers = new ArrayList<>();

    @BeforeEach
    void setUp() throws IOException {
        server = new MockWebServer();
        server.start();
    }

    @AfterEach
    void tearDown() throws IOException {
        server.shutdown();
        for (MockWebServer other : otherServers) {
            other.shutdown();
        }
    }

    private ScanConfig config() {
        ScanConfig config = new ScanConfig();
        config.setTargetUrl(server.url("/").toString());
        config.setEvidenceLogFile(dir.resolve("evidence.jsonl").toString());
        config.setEvidenceHarFile(dir.resolve("evidence.har").toString());
        return config;
    }

    private ScanConfig credentialedConfig() {
        ScanConfig config = config();
        config.setBearerToken(TOKEN);
        config.addHeader("Authorization", "Bearer " + TOKEN);
        config.setSecondaryBearerToken(SECONDARY);
        config.setApiKey(API_KEY);
        config.addHeader("X-API-Key", API_KEY);
        return config;
    }

    /** Runs {@code requests} with a client recording to a fresh evidence log, then returns the JSON lines. */
    private List<JsonNode> record(ScanConfig config, Consumer<OkHttpClient.Builder> transport,
                                  IoConsumer<HttpClient> requests) throws IOException {
        try (EvidenceLog log = EvidenceLog.open(config)) {
            requests.accept(new HttpClient(config, log, transport));
        }
        List<JsonNode> lines = new ArrayList<>();
        for (String line : Files.readAllLines(dir.resolve("evidence.jsonl"))) {
            lines.add(MAPPER.readTree(line));
        }
        return lines;
    }

    private List<JsonNode> record(ScanConfig config, IoConsumer<HttpClient> requests) throws IOException {
        return record(config, builder -> { }, requests);
    }

    @FunctionalInterface
    private interface IoConsumer<T> {
        void accept(T value) throws IOException;
    }

    private static String header(JsonNode headers, String name) {
        for (JsonNode header : headers) {
            if (header.get("name").asText().equalsIgnoreCase(name)) {
                return header.get("value").asText();
            }
        }
        return null;
    }

    @Test
    @DisplayName("A credentialed request and a no-auth probe are told apart, and both carry the check")
    void noAuthProbeIsVisiblyUnauthenticated() throws IOException {
        server.enqueue(new MockResponse().setBody("{\"ok\":true}").setHeader("Content-Type", "application/json"));
        server.enqueue(new MockResponse().setResponseCode(401).setBody("{\"error\":\"unauthorized\"}"));

        List<JsonNode> lines = record(credentialedConfig(), client -> {
            try (EvidenceLog.Attribution ignored = EvidenceLog.attribute("ASTF-API2-2023", "GET /api/items")) {
                client.getWithStatus(server.url("/api/items").toString(), Map.of());
                client.getWithStatusNoAuth(server.url("/api/items").toString());
            }
        });

        assertEquals(2, lines.size());
        JsonNode authed = lines.get(0);
        assertEquals("ASTF-API2-2023", authed.get("check").asText());
        assertEquals("GET /api/items", authed.get("endpoint").asText());
        assertEquals("Bearer [REDACTED]", header(authed.at("/request/headers"), "Authorization"));
        assertEquals("[REDACTED]", header(authed.at("/request/headers"), "X-API-Key"));
        assertEquals("{\"ok\":true}", authed.at("/response/body/text").asText());

        JsonNode anonymous = lines.get(1);
        assertNull(header(anonymous.at("/request/headers"), "Authorization"),
                "the no-auth probe must show that no Authorization header was sent");
        assertNull(header(anonymous.at("/request/headers"), "X-API-Key"));
        assertEquals(401, anonymous.at("/response/status").asInt());
        assertTrue(anonymous.get("call").asLong() != authed.get("call").asLong());
    }

    @Test
    @DisplayName("The Basic Auth retry, which callers never see, is recorded as a second hop of the same call")
    void basicAuthRetryIsRecorded() throws IOException {
        server.enqueue(new MockResponse().setResponseCode(401).setHeader("WWW-Authenticate", "Basic realm=\"api\""));
        server.enqueue(new MockResponse().setBody("welcome"));
        ScanConfig config = config();
        config.setBasicAuthUsername("alice");
        config.setBasicAuthPassword(PASSWORD);

        List<JsonNode> lines = record(config, client ->
                assertEquals(200, client.getWithStatus(server.url("/private").toString(), Map.of()).getStatusCode()));

        assertEquals(2, lines.size());
        assertEquals(lines.get(0).get("call").asLong(), lines.get(1).get("call").asLong());
        assertNull(header(lines.get(0).at("/request/headers"), "Authorization"));
        assertEquals("Basic realm=\"api\"", header(lines.get(0).at("/response/headers"), "WWW-Authenticate"));
        assertEquals("Basic [REDACTED]", header(lines.get(1).at("/request/headers"), "Authorization"));
        assertEquals("welcome", lines.get(1).at("/response/body/text").asText());
    }

    @Test
    @DisplayName("A redirect to another host is recorded hop by hop, the second hop without credentials")
    void redirectHopsShowCredentialsStayOnTarget() throws IOException {
        MockWebServer other = new MockWebServer();
        otherServers.add(other);
        other.enqueue(new MockResponse().setBody("elsewhere"));
        server.enqueue(new MockResponse().setResponseCode(302).setHeader("Location", other.url("/landing")));

        List<JsonNode> lines = record(credentialedConfig(), client ->
                client.getWithStatus(server.url("/go").toString(), Map.of()));

        assertEquals(2, lines.size());
        assertEquals(lines.get(0).get("call").asLong(), lines.get(1).get("call").asLong());
        assertEquals(302, lines.get(0).at("/response/status").asInt());
        assertEquals("Bearer [REDACTED]", header(lines.get(0).at("/request/headers"), "Authorization"));
        assertTrue(lines.get(1).at("/request/url").asText().startsWith(other.url("/").toString()));
        assertNull(header(lines.get(1).at("/request/headers"), "Authorization"),
                "credentials are stripped off-target, and the evidence shows it");
        assertNull(header(lines.get(1).at("/request/headers"), "X-API-Key"));
    }

    @Test
    @DisplayName("Request bodies are recorded, with credential fields masked")
    void requestBodies() throws IOException {
        server.enqueue(new MockResponse().setBody("{}"));

        List<JsonNode> lines = record(config(), client -> client.postWithStatus(server.url("/login").toString(),
                Map.of(), "application/json", "{\"username\":\"bob\",\"password\":\"hunter2\"}"));

        JsonNode request = lines.get(0).get("request");
        assertEquals("POST", request.get("method").asText());
        assertEquals("{\"username\":\"bob\",\"password\":\"[REDACTED]\"}", request.at("/body/text").asText());
        assertTrue(header(request.get("headers"), "Content-Type").startsWith("application/json"));
    }

    @Test
    @DisplayName("A gzip response is recorded decoded, and the caller still reads it")
    void gzipResponseIsDecoded() throws IOException {
        Buffer compressed = new Buffer();
        try (BufferedSink gzip = Okio.buffer(new GzipSink(compressed))) {
            gzip.writeUtf8("{\"compressed\":true}");
        }
        server.enqueue(new MockResponse().setBody(compressed).setHeader("Content-Encoding", "gzip")
                .setHeader("Content-Type", "application/json"));

        List<JsonNode> lines = record(config(), client -> assertEquals("{\"compressed\":true}",
                client.getWithStatus(server.url("/z").toString(), Map.of()).getBody()));

        assertEquals("{\"compressed\":true}", lines.get(0).at("/response/body/text").asText());
        assertFalse(lines.get(0).at("/response/body/truncated").asBoolean());
    }

    @Test
    @DisplayName("Bodies over 64 KB are cut in the evidence only; the caller gets the whole body")
    void largeBodiesAreTruncated() throws IOException {
        String large = "a".repeat(100 * 1024);
        server.enqueue(new MockResponse().setBody(large).setHeader("Content-Type", "text/plain"));

        List<JsonNode> lines = record(config(), client -> assertEquals(large,
                client.getWithStatus(server.url("/big").toString(), Map.of()).getBody()));

        JsonNode body = lines.get(0).at("/response/body");
        assertTrue(body.get("truncated").asBoolean());
        assertEquals(EvidenceLog.MAX_BODY_BYTES, body.get("text").asText().length());
        assertEquals(100 * 1024, body.get("size").asLong());
    }

    @Test
    @DisplayName("A JSON string value of 100,000 characters in the request and the response does not fail the call")
    void longJsonStringValues() throws IOException {
        String json = "{\"password\":\"hunter2\",\"avatar\":\"" + "A".repeat(100_000) + "\"}";
        server.enqueue(new MockResponse().setBody(json).setHeader("Content-Type", "application/json"));

        List<JsonNode> lines = record(config(), client -> assertEquals(json,
                client.postWithStatus(server.url("/profile").toString(), Map.of(), "application/json", json).getBody()));

        assertEquals(1, lines.size());
        for (String body : List.of("/request/body", "/response/body")) {
            assertTrue(lines.get(0).at(body + "/truncated").asBoolean(), body);
            assertTrue(lines.get(0).at(body + "/text").asText()
                    .startsWith("{\"password\":\"[REDACTED]\",\"avatar\":\"AAAA"), body);
        }
    }

    @Test
    @DisplayName("A fault in the evidence log, even an Error, never fails the call or replaces its error")
    void evidenceFaultNeverFailsTheCall() throws IOException {
        server.enqueue(new MockResponse().setBody("ok"));
        MockWebServer closed = new MockWebServer();
        closed.start();
        String unreachable = closed.url("/down").toString();
        closed.shutdown();
        EvidenceLog log = mock(EvidenceLog.class);
        doThrow(new StackOverflowError()).when(log).record(any());

        HttpClient client = new HttpClient(config(), log);

        assertEquals("ok", client.getWithStatus(server.url("/x").toString(), Map.of()).getBody());
        assertThrows(IOException.class, () -> client.getWithStatus(unreachable, Map.of()));
        verify(log, times(2)).record(any());
    }

    @Test
    @DisplayName("A refused connection is recorded with the check and the error")
    void connectionFailureIsRecorded() throws IOException {
        MockWebServer closed = new MockWebServer();
        closed.start();
        String url = closed.url("/down").toString();
        closed.shutdown();

        List<JsonNode> lines = record(config(), client -> {
            try (EvidenceLog.Attribution ignored = EvidenceLog.attribute("discovery", null)) {
                assertThrows(IOException.class, () -> client.getWithStatus(url, Map.of()));
            }
        });

        assertEquals(1, lines.size());
        assertEquals("discovery", lines.get(0).get("check").asText());
        assertEquals(url, lines.get(0).at("/request/url").asText());
        assertFalse(lines.get(0).has("response"));
        assertTrue(lines.get(0).get("error").asText().contains("Exception"), lines.get(0).toString());
    }

    @Test
    @DisplayName("A redirect that cannot be followed records the redirect and then the failure, in one call")
    void unfollowableRedirectIsRecorded() throws IOException {
        MockWebServer closed = new MockWebServer();
        closed.start();
        String unreachable = closed.url("/gone").toString();
        closed.shutdown();
        server.enqueue(new MockResponse().setResponseCode(302).setHeader("Location", unreachable));

        List<JsonNode> lines = record(config(), client ->
                assertThrows(IOException.class, () -> client.getWithStatus(server.url("/moved").toString(), Map.of())));

        assertEquals(2, lines.size());
        assertEquals(302, lines.get(0).at("/response/status").asInt());
        assertEquals(lines.get(0).get("call").asLong(), lines.get(1).get("call").asLong());
        assertFalse(lines.get(1).has("response"));
        assertTrue(lines.get(1).has("error"), lines.get(1).toString());
    }

    @Test
    @DisplayName("A read timeout is recorded once, and the caller still gets the timeout")
    void readTimeoutIsRecorded() throws IOException {
        server.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE));

        List<JsonNode> lines = record(config(), builder -> builder.readTimeout(Duration.ofMillis(300)),
                client -> assertThrows(SocketTimeoutException.class,
                        () -> client.getWithStatus(server.url("/hang").toString(), Map.of())));

        assertEquals(1, lines.size(), "the hop that timed out records it; the call does not repeat it");
        JsonNode timedOut = lines.get(0);
        assertFalse(timedOut.has("response"));
        assertTrue(timedOut.get("error").asText().startsWith("SocketTimeoutException"), timedOut.toString());
    }

    @Test
    @DisplayName("Clients derived from the base client record too (no-redirect client)")
    void derivedClientsRecord() throws IOException {
        server.enqueue(new MockResponse().setResponseCode(302).setHeader("Location", "https://evil.example/?token=t"));

        List<JsonNode> lines = record(config(), client ->
                assertEquals(302, client.getWithStatusNoRedirect(server.url("/r").toString(), Map.of()).getStatusCode()));

        assertEquals(1, lines.size());
        assertEquals("https://evil.example/?token=[REDACTED]", header(lines.get(0).at("/response/headers"), "Location"));
    }

    @Test
    @DisplayName("No configured secret appears anywhere in either evidence file")
    void noConfiguredSecretInEvidenceFiles() throws IOException {
        // Echo the Authorization and API key headers back, so secrets also travel in bodies.
        server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
            @Override
            public MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request) {
                if (request.getHeader("Authorization") == null && request.getPath().startsWith("/basic")) {
                    return new MockResponse().setResponseCode(401).setHeader("WWW-Authenticate", "Basic");
                }
                return new MockResponse().setHeader("Set-Cookie", "session=" + TOKEN + "; HttpOnly")
                        .setBody("auth=" + request.getHeader("Authorization") + " key=" + request.getHeader("X-API-Key"));
            }
        });
        ScanConfig config = credentialedConfig();
        config.setBasicAuthUsername("alice");
        config.setBasicAuthPassword(PASSWORD);

        record(config, client -> {
            String base = server.url("/").toString();
            client.getWithStatus(base + "items?api_key=" + API_KEY, Map.of());
            client.getWithStatus(base + "items", Map.of());   // carries the cookie set above
            client.getWithStatusNoAuth(base + "items");
            client.sendWithStatusAsSecondary("GET", base + "items", null, null);
            client.postWithStatus(base + "login", Map.of(), "application/json",
                    "{\"token\":\"" + TOKEN + "\",\"password\":\"" + PASSWORD + "\"}");
            client.getWithStatusNoAuth(base + "basic");
        });

        for (String name : List.of("evidence.jsonl", "evidence.har")) {
            String content = Files.readString(dir.resolve(name));
            for (String secret : List.of(TOKEN, SECONDARY, API_KEY, PASSWORD)) {
                assertFalse(content.contains(secret), name + " contains " + secret);
            }
            assertTrue(content.contains("[REDACTED]"), name);
        }
    }

    @Test
    @DisplayName("With --evidence-include-secrets the configured token is written as sent")
    void includeSecretsKeepsToken() throws IOException {
        server.enqueue(new MockResponse().setBody("ok"));
        ScanConfig config = credentialedConfig();
        config.setEvidenceIncludeSecrets(true);

        List<JsonNode> lines = record(config, client -> client.getWithStatus(server.url("/x").toString(), Map.of()));

        assertEquals("Bearer " + TOKEN, header(lines.get(0).at("/request/headers"), "Authorization"));
    }
}
