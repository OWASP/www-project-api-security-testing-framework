package org.owasp.astf.cli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import picocli.CommandLine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the CLI end to end against a local server and checks its exit code. The server answers
 * one JSON endpoint without any security headers, so the Security Misconfiguration check
 * reports "Missing Security Response Headers" at MEDIUM and nothing more severe.
 */
@DisplayName("ASTFCli exit codes")
class ASTFCliTest {

    @TempDir
    Path tempDir;

    private MockWebServer server;
    private Path endpointsFile;
    private Path report;

    @BeforeEach
    void setUp() throws IOException {
        server = new MockWebServer();
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                if ("/api/items".equals(request.getPath())) {
                    return new MockResponse().setResponseCode(200)
                            .setHeader("Content-Type", "application/json")
                            .setBody("[{\"id\":1,\"name\":\"item\"}]");
                }
                return new MockResponse().setResponseCode(404);
            }
        });
        server.start();

        endpointsFile = tempDir.resolve("endpoints.txt");
        Files.writeString(endpointsFile, "GET /api/items\n");
        report = tempDir.resolve("report.json");
    }

    @AfterEach
    void tearDown() throws IOException {
        server.shutdown();
    }

    /** Scans the local server with the Security Misconfiguration check only. */
    private int scan(String... extraArgs) {
        List<String> args = new ArrayList<>(List.of(
                "-u", server.url("/").toString(),
                "--endpoints-file", endpointsFile.toString(),
                "--test-cases", "ASTF-API8-2023",
                "-o", report.toString()));
        args.addAll(List.of(extraArgs));
        return new CommandLine(new ASTFCli()).execute(args.toArray(new String[0]));
    }

    private List<String> reportedSeverities() throws IOException {
        JsonNode root = new ObjectMapper().readTree(report.toFile());
        List<String> severities = new ArrayList<>();
        root.get("findings").forEach(finding -> severities.add(finding.get("severity").asText()));
        return severities;
    }

    @Test
    @DisplayName("Without --fail-on any finding exits 1, as before")
    void anyFindingFailsByDefault() throws IOException {
        assertEquals(1, scan());

        List<String> severities = reportedSeverities();
        assertTrue(severities.contains("MEDIUM"), severities.toString());
        assertFalse(severities.contains("HIGH") || severities.contains("CRITICAL"), severities.toString());
    }

    @Test
    @DisplayName("Findings below --fail-on are reported but exit 0")
    void findingsBelowThresholdExitZero() throws IOException {
        assertEquals(0, scan("--fail-on", "HIGH"));

        assertFalse(reportedSeverities().isEmpty(), "the findings must still be in the report");
    }

    @Test
    @DisplayName("A finding at the --fail-on severity exits 1")
    void findingAtThresholdExitsOne() {
        assertEquals(1, scan("--fail-on", "medium"));
    }

    @Test
    @DisplayName("An invalid --fail-on value is a configuration error and nothing is sent")
    void invalidThresholdIsConfigurationError() {
        assertEquals(2, scan("--fail-on", "severe"));

        assertEquals(0, server.getRequestCount());
    }

    @Test
    @DisplayName("failOn is read from the config file and --fail-on overrides it")
    void configFileThresholdAndOverride() throws IOException {
        Path config = tempDir.resolve("scan.yaml");
        Files.writeString(config, "failOn: CRITICAL\n");

        assertEquals(0, scan("-c", config.toString()));
        assertEquals(1, scan("-c", config.toString(), "--fail-on", "LOW"));
    }

    @Test
    @DisplayName("An unreachable target exits 2, not 0, and the report says the scan is incomplete")
    void unreachableTargetExitsTwo() throws IOException {
        server.shutdown();

        assertEquals(2, scan());

        JsonNode root = new ObjectMapper().readTree(report.toFile());
        assertFalse(root.get("scanComplete").asBoolean());
        assertEquals(1, root.get("incompleteReasons").size());
    }
}
