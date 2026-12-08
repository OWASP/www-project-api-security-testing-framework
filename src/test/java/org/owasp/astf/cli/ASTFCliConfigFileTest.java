package org.owasp.astf.cli;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import picocli.CommandLine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A config file with a key ASTF does not read stops the CLI before anything is sent (#218). */
@DisplayName("ASTFCli config file keys")
class ASTFCliConfigFileTest {

    @TempDir
    Path tempDir;

    private MockWebServer server;

    @BeforeEach
    void setUp() throws IOException {
        server = new MockWebServer();
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                return new MockResponse().setResponseCode(200)
                        .setHeader("Content-Type", "application/json").setBody("[]");
            }
        });
        server.start();
    }

    @AfterEach
    void tearDown() throws IOException {
        server.shutdown();
    }

    private int run(Path config, ByteArrayOutputStream stderr) throws IOException {
        Path endpoints = tempDir.resolve("endpoints.txt");
        Files.writeString(endpoints, "GET /api/items\n");
        PrintStream originalErr = System.err;
        System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
        try {
            return new CommandLine(new ASTFCli()).execute(
                    "-c", config.toString(),
                    "--endpoints-file", endpoints.toString(),
                    "--test-cases", "ASTF-API8-2023",
                    "-o", tempDir.resolve("report.json").toString());
        } finally {
            System.setErr(originalErr);
        }
    }

    @Test
    @DisplayName("An unknown key is a configuration error (exit 2) and no request is sent")
    void unknownKeyStopsTheScan() throws IOException {
        Path config = tempDir.resolve("scan.yaml");
        Files.writeString(config, "targetUrl: " + server.url("/") + "\noutputformat: HTML\n");
        ByteArrayOutputStream stderr = new ByteArrayOutputStream();

        int exitCode = run(config, stderr);

        String err = stderr.toString(StandardCharsets.UTF_8);
        assertEquals(2, exitCode, err);
        assertTrue(err.contains("Configuration error: Unknown key in config file " + config), err);
        assertTrue(err.contains("outputformat (did you mean outputFormat?)"), err);
        assertEquals(0, server.getRequestCount(), "nothing may be sent with a config that was misread");
    }

    @Test
    @DisplayName("A config file with known keys only still scans")
    void knownKeysScan() throws IOException {
        Path config = tempDir.resolve("scan.yaml");
        Files.writeString(config, "targetUrl: " + server.url("/") + "\noutputFormat: JSON\n");
        ByteArrayOutputStream stderr = new ByteArrayOutputStream();

        int exitCode = run(config, stderr);

        assertNotEquals(2, exitCode, stderr.toString(StandardCharsets.UTF_8));
        assertTrue(server.getRequestCount() > 0);
        assertTrue(Files.exists(tempDir.resolve("report.json")));
    }
}
