package org.owasp.astf.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.evidence.EvidenceLog;
import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.testcases.TestCase;
import org.owasp.astf.testcases.TestCaseRegistry;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Every exchange of a scan is attributed to the check and endpoint, or the scan phase, that sent it. */
@DisplayName("Scanner evidence attribution")
class ScannerEvidenceTest {

    @TempDir
    Path dir;

    private MockWebServer server;

    @BeforeEach
    void setUp() throws IOException {
        server = new MockWebServer();
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                if ("/api/users".equals(request.getPath())) {
                    return new MockResponse().setHeader("Content-Type", "application/json")
                            .setBody("[{\"id\":42}]");
                }
                return new MockResponse().setResponseCode(404);
            }
        });
        server.start();
    }

    @AfterEach
    void tearDown() throws IOException {
        server.shutdown();
    }

    /** Sends one GET to the endpoint under test. */
    private record ProbeTestCase(String id) implements TestCase {
        @Override
        public String getId() {
            return id;
        }

        @Override
        public String getName() {
            return id;
        }

        @Override
        public String getDescription() {
            return id;
        }

        @Override
        public List<Finding> execute(EndpointInfo endpoint, HttpClient httpClient) throws IOException {
            httpClient.getWithStatus(endpoint.getFullUrl(), Map.of());
            return List.of();
        }
    }

    private List<JsonNode> scan(ScanConfig config) throws IOException {
        config.setEvidenceLogFile(dir.resolve("evidence.jsonl").toString());
        TestCaseRegistry registry = new TestCaseRegistry() {
            @Override
            public List<TestCase> getEnabledTestCases(ScanConfig cfg) {
                return List.of(new ProbeTestCase("CHECK-A"), new ProbeTestCase("CHECK-B"));
            }
        };
        try (EvidenceLog log = EvidenceLog.open(config)) {
            new Scanner(config, registry, log).scan();
        }
        List<JsonNode> lines = new ArrayList<>();
        ObjectMapper mapper = new ObjectMapper();
        for (String line : Files.readAllLines(dir.resolve("evidence.jsonl"))) {
            lines.add(mapper.readTree(line));
        }
        return lines;
    }

    private ScanConfig config() {
        ScanConfig config = new ScanConfig();
        config.setTargetUrl(server.url("/").toString());
        config.setTimeoutMinutes(1);
        return config;
    }

    @Test
    @DisplayName("Requests sent by a check carry its id and the endpoint it was testing")
    void checksAreAttributed() throws IOException {
        ScanConfig config = config();
        config.setDiscoveryEnabled(false);
        config.addEndpoint(new EndpointInfo("/api/a", "GET"));
        config.addEndpoint(new EndpointInfo("/api/b", "POST"));

        List<JsonNode> lines = scan(config);

        assertEquals(4, lines.size());
        List<String> pairs = lines.stream()
                .map(l -> l.get("check").asText() + " " + l.get("endpoint").asText() + " -> " + l.at("/request/url").asText())
                .sorted().toList();
        String base = server.url("/").toString();
        assertEquals(List.of(
                "CHECK-A GET /api/a -> " + base + "api/a",
                "CHECK-A POST /api/b -> " + base + "api/b",
                "CHECK-B GET /api/a -> " + base + "api/a",
                "CHECK-B POST /api/b -> " + base + "api/b"), pairs);
    }

    @Test
    @DisplayName("Path-template resolution and discovery requests are attributed to their scan phase")
    void scanPhasesAreAttributed() throws IOException {
        ScanConfig templated = config();
        templated.setDiscoveryEnabled(false);
        templated.addEndpoint(new EndpointInfo("/api/users/{id}", "GET"));

        List<JsonNode> lines = scan(templated);

        JsonNode resolution = lines.get(0);
        assertEquals("path-resolution", resolution.get("check").asText());
        assertEquals("GET /api/users/{id}", resolution.get("endpoint").asText());
        assertTrue(lines.stream().anyMatch(l -> "GET /api/users/42".equals(l.get("endpoint").asText())),
                "checks run on the resolved endpoint");

        ScanConfig discovering = config();
        List<JsonNode> discovery = scan(discovering);
        assertFalse(discovery.isEmpty());
        assertEquals("discovery", discovery.get(0).get("check").asText());
        assertTrue(discovery.get(0).get("endpoint").isNull());
    }
}
