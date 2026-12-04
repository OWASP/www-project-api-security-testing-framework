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

/** Runs the CLI end to end with --evidence-log and --evidence-har against a local server. */
@DisplayName("ASTFCli evidence files")
class ASTFCliEvidenceTest {

    private static final String TOKEN = "cli-token-0123456789";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path dir;

    private MockWebServer server;
    private Path endpointsFile;

    @BeforeEach
    void setUp() throws IOException {
        server = new MockWebServer();
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                if ("/api/items".equals(request.getPath())) {
                    return new MockResponse().setHeader("Content-Type", "application/json").setBody("[{\"id\":1}]");
                }
                return new MockResponse().setResponseCode(404);
            }
        });
        server.start();
        endpointsFile = dir.resolve("endpoints.txt");
        Files.writeString(endpointsFile, "GET /api/items\n");
    }

    @AfterEach
    void tearDown() throws IOException {
        server.shutdown();
    }

    private int run(String... extraArgs) {
        List<String> args = new ArrayList<>(List.of(
                "-u", server.url("/").toString(),
                "--endpoints-file", endpointsFile.toString(),
                "--test-cases", "ASTF-API8-2023",
                "--token", TOKEN,
                "-o", dir.resolve("report.json").toString()));
        args.addAll(List.of(extraArgs));
        return new CommandLine(new ASTFCli()).execute(args.toArray(new String[0]));
    }

    @Test
    @DisplayName("--evidence-log and --evidence-har record every request of the scan, tagged and redacted")
    void writesBothEvidenceFiles() throws IOException {
        Path jsonl = dir.resolve("evidence.jsonl");
        Path har = dir.resolve("evidence.har");

        assertEquals(1, run("--evidence-log", jsonl.toString(), "--evidence-har", har.toString()));

        List<String> lines = Files.readAllLines(jsonl);
        assertEquals(server.getRequestCount(), lines.size(), "one line per request the server received");
        for (String line : lines) {
            assertEquals("ASTF-API8-2023", MAPPER.readTree(line).get("check").asText());
        }
        JsonNode entries = MAPPER.readTree(har.toFile()).at("/log/entries");
        assertEquals(lines.size(), entries.size());
        assertFalse(Files.readString(jsonl).contains(TOKEN));
        assertFalse(Files.readString(har).contains(TOKEN));
        assertTrue(Files.readString(jsonl).contains("Bearer [REDACTED]"));
    }

    @Test
    @DisplayName("The evidence keys in a config file are read")
    void configFileKeys() throws IOException {
        Path jsonl = dir.resolve("from-config.jsonl");
        Path config = dir.resolve("scan.yaml");
        Files.writeString(config, "evidenceLog: '" + jsonl + "'\nevidenceIncludeSecrets: true\n");

        run("-c", config.toString());

        assertTrue(Files.readString(jsonl).contains("Bearer " + TOKEN), "evidenceIncludeSecrets: true keeps the token");
    }

    @Test
    @DisplayName("An evidence file that cannot be created is a configuration error, before anything is sent")
    void uncreatableEvidenceFile() {
        assertEquals(2, run("--evidence-log", dir.resolve("no-such-dir").resolve("e.jsonl").toString()));

        assertEquals(0, server.getRequestCount());
    }

    @Test
    @DisplayName("The evidence files and the report must be different files")
    void evidencePathClash() {
        assertEquals(2, run("--evidence-log", dir.resolve("report.json").toString()));
        assertEquals(2, run("--evidence-log", dir.resolve("e.out").toString(),
                "--evidence-har", dir.resolve(".").resolve("e.out").toString()));

        assertEquals(0, server.getRequestCount());
    }
}
