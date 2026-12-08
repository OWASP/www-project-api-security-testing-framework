package org.owasp.astf.core.config;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.astf.core.EndpointInfo;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Unknown keys in config files fail the load instead of being ignored (#218). */
@DisplayName("Unknown config file keys")
class ConfigKeyCheckTest {

    private static final String CREDENTIAL_NOTE = "\nPass the bearer token, secondary token, API key and client"
            + " certificate on the command line (--token, --secondary-token, --api-key, --client-cert), or send a"
            + " token as a header under headers. HTTP Basic credentials go under basicAuth.\n";

    @TempDir
    Path tempDir;

    private ConfigLoader loader;

    @BeforeEach
    void setUp() {
        loader = new ConfigLoader(name -> null);
    }

    private ScanConfig load(String fileName, String content) throws IOException {
        Path file = tempDir.resolve(fileName);
        Files.writeString(file, content);
        return loader.loadFromFile(file.toString());
    }

    private String rejection(String fileName, String content) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> load(fileName, content));
        return e.getMessage();
    }

    private static int occurrences(String text, String part) {
        return text.split(Pattern.quote(part), -1).length - 1;
    }

    @Test
    @DisplayName("A misspelled key fails the load and names the key that was meant")
    void misspelledKey() {
        String message = rejection("config.yaml", """
                targetUrl: https://api.example.com
                outputformat: HTML
                disableTestcases:
                  - ASTF-API4-2023
                timeoutMinuts: 5
                """);

        assertTrue(message.startsWith("Unknown keys in config file " + tempDir.resolve("config.yaml")), message);
        assertTrue(message.contains("\n  outputformat (did you mean outputFormat?)"), message);
        assertTrue(message.contains("\n  disableTestcases (did you mean disableTestCases?)"), message);
        assertTrue(message.contains("\n  timeoutMinuts (did you mean timeoutMinutes?)"), message);
        assertFalse(message.contains("targetUrl"), message);
        assertFalse(message.contains("--token"), "no credential note without a credential key: " + message);
    }

    @Test
    @DisplayName("Nested sections such as the old quickstart example are reported, with the note on credentials")
    void nestedSections() {
        String message = rejection("quickstart.yaml", """
                target:
                  url: "https://api.example.com"
                  discoveryEnabled: true
                auth:
                  bearerToken: "YOUR_TOKEN_HERE"
                output:
                  format: "HTML"
                """);

        assertTrue(message.contains("\n  target\n  auth\n  output\n"), message);
        assertEquals(1, occurrences(message, CREDENTIAL_NOTE), message);
        // Only the top-level key is reported, not every key under it.
        assertFalse(message.contains("target.url"), message);
        assertFalse(message.contains("bearerToken"), message);
    }

    @Test
    @DisplayName("Credential keys that are only taken from the command line get one note")
    void credentialKey() {
        String message = rejection("config.yml", """
                targetUrl: https://api.example.com
                bearerToken: abc
                apiKey: def
                """);

        assertTrue(message.contains("\n  bearerToken\n  apiKey\n"), message);
        assertEquals(1, occurrences(message, CREDENTIAL_NOTE), "the note is given once: " + message);
    }

    @Test
    @DisplayName("Keys inside proxy, basicAuth and endpoint entries are checked, with their path")
    void nestedKeys() {
        String message = rejection("config.yaml", """
                targetUrl: https://api.example.com
                proxy:
                  hots: 127.0.0.1
                  port: 8080
                basicAuth:
                  username: admin
                  pasword: secret
                endpoints:
                  - path: /api/users
                    method: GET
                  - path: /api/users
                    methd: POST
                    auth: false
                """);

        assertTrue(message.contains("\n  proxy.hots (did you mean host?)"), message);
        assertTrue(message.contains("\n  basicAuth.pasword (did you mean password?)"), message);
        assertTrue(message.contains("\n  endpoints[1].methd (did you mean method?)"), message);
        assertEquals(5, message.lines().count(), "three keys plus the first and last line: " + message);
    }

    @Test
    @DisplayName("Header names and request bodies are free-form")
    void freeFormParts() throws IOException {
        ScanConfig config = load("config.yaml", """
                targetUrl: https://api.example.com
                headers:
                  X-Tenant: acme
                  whatever_name: "1"
                endpoints:
                  - path: /api/users
                    method: POST
                    requestBody:
                      username: alice
                      profile:
                        anything: goes
                """);

        assertEquals("acme", config.getHeaders().get("X-Tenant"));
        assertEquals("1", config.getHeaders().get("whatever_name"));
        EndpointInfo endpoint = config.getEndpoints().get(0);
        assertEquals("{\"username\":\"alice\",\"profile\":{\"anything\":\"goes\"}}", endpoint.getRequestBody());
    }

    @Test
    @DisplayName("Both auth flags on one endpoint are accepted, and auth still wins")
    void bothAuthFlags() throws IOException {
        ScanConfig config = load("config.yaml", """
                targetUrl: https://api.example.com
                endpoints:
                  - path: /public
                    auth: false
                    requiresAuthentication: true
                  - path: /legacy
                    requiresAuthentication: false
                  - path: /default
                """);

        assertFalse(config.getEndpoints().get(0).isRequiresAuthentication());
        assertFalse(config.getEndpoints().get(1).isRequiresAuthentication());
        assertTrue(config.getEndpoints().get(2).isRequiresAuthentication());
    }

    @Test
    @DisplayName("An endpoint entry without a path reports only its misspelled key")
    void skippedEndpointEntry() {
        String message = rejection("config.yaml", """
                targetUrl: https://api.example.com
                endpoints:
                  - pth: /api/users
                    method: POST
                    auth: false
                    requestBody: '{"a": 1}'
                """);

        assertTrue(message.startsWith("Unknown key in config file"), message);
        assertTrue(message.contains("\n  endpoints[0].pth (did you mean path?)"), message);
        assertEquals(3, message.lines().count(), message);
    }

    @Test
    @DisplayName("JSON files are checked the same way")
    void jsonFile() {
        String message = rejection("config.json", """
                {"targetUrl": "https://api.example.com", "outputFile": "r.json", "Threads": 4}
                """);

        assertTrue(message.startsWith("Unknown key in config file"), message);
        assertTrue(message.contains("ASTF does not read it, so it would have no effect:"), message);
        assertTrue(message.contains("\n  Threads (did you mean threads?)"), message);
    }

    @Test
    @DisplayName("Properties files are checked too; header.* keys are header names")
    void propertiesFile() throws IOException {
        String message = rejection("config.properties", """
                targetUrl=https://api.example.com
                header.X-Tenant=acme
                proxy.hots=127.0.0.1
                outputformat=HTML
                token=abc
                """);
        assertTrue(message.contains("\n  outputformat (did you mean outputFormat?)"), message);
        assertTrue(message.contains("\n  proxy.hots (did you mean proxy.host?)"), message);
        assertTrue(message.contains("\n  token" + CREDENTIAL_NOTE), message);
        assertFalse(message.contains("header.X-Tenant"), message);

        ScanConfig config = load("ok.properties", """
                targetUrl=https://api.example.com
                header.X-Tenant=acme
                proxy.host=127.0.0.1
                """);
        assertEquals("acme", config.getHeaders().get("X-Tenant"));
        assertEquals("127.0.0.1", config.getProxyHost());
    }

    @Test
    @DisplayName("Every supported YAML key is accepted")
    void everySupportedYamlKey() throws IOException {
        Path endpoints = tempDir.resolve("endpoints.txt");
        Files.writeString(endpoints, "GET /api/a\n");
        ScanConfig config = load("full.yaml", """
                targetUrl: https://api.example.com
                outputFile: report.sarif
                outputFormat: SARIF
                threads: 4
                timeoutMinutes: 5
                discoveryEnabled: false
                openApiSpec: ./openapi.yaml
                allowDestructive: false
                verbose: true
                followRedirects: false
                scopeHosts:
                  - auth.example.com
                headers:
                  Accept: application/json
                proxy:
                  host: 127.0.0.1
                  port: 8080
                  username: proxyuser
                  password: proxypass
                basicAuth:
                  username: admin
                  password: change-me
                endpointsFile: %s
                endpoints:
                  - path: /api/users
                    method: POST
                    auth: true
                    requiresAuthentication: true
                    requestBody: '{"name": "alice"}'
                enableTestCases:
                  - ASTF-API1-2023
                disableTestCases:
                  - ASTF-API10-2023
                """.formatted(endpoints));

        assertEquals(ScanConfig.OutputFormat.SARIF, config.getOutputFormat());
        assertEquals(8080, config.getProxyPort());
        assertEquals("admin", config.getBasicAuthUsername());
        assertEquals(List.of("ASTF-API10-2023"), config.getDisabledTestCaseIds());
    }

    @Test
    @DisplayName("Every supported properties key is accepted")
    void everySupportedPropertiesKey() throws IOException {
        ScanConfig config = load("full.properties", """
                targetUrl=https://api.example.com
                outputFile=report.html
                outputFormat=HTML
                threads=4
                timeoutMinutes=5
                discoveryEnabled=false
                allowDestructive=false
                verbose=true
                followRedirects=false
                scopeHosts=auth.example.com
                header.Accept=application/json
                proxy.host=127.0.0.1
                proxy.port=8080
                proxy.username=proxyuser
                proxy.password=proxypass
                basicAuth.username=admin
                basicAuth.password=change-me
                enableTestCases=ASTF-API1-2023
                disableTestCases=ASTF-API10-2023
                """);

        assertEquals(ScanConfig.OutputFormat.HTML, config.getOutputFormat());
        assertEquals("proxyuser", config.getProxyUsername());
    }

    @Test
    @DisplayName("Every example config in docs/examples loads")
    void documentedExamplesLoad() throws IOException {
        List<Path> examples;
        try (Stream<Path> files = Files.list(Path.of("docs", "examples"))) {
            examples = files.filter(f -> f.toString().matches(".*\\.(ya?ml|json|properties)")).sorted().toList();
        }
        assertTrue(examples.size() >= 3, "examples found: " + examples);

        for (Path example : examples) {
            ScanConfig config = loader.loadFromFile(example.toString());
            assertEquals("https://api.example.com/", config.getTargetUrl(), example.toString());
        }

        ScanConfig quickstart = loader.loadFromFile(Path.of("docs", "examples", "quickstart.yaml").toString());
        assertEquals(ScanConfig.OutputFormat.HTML, quickstart.getOutputFormat());
        assertEquals("report.html", quickstart.getOutputFile());
    }

    @Test
    @DisplayName("A YAML file that is not a mapping is rejected; an empty file is not")
    void notAMapping() throws IOException {
        String message = rejection("list.yaml", "- targetUrl: https://api.example.com\n");
        assertTrue(message.contains("must hold key: value settings at the top level, not array"), message);

        String scalar = rejection("scalar.yaml", "targetUrl=https://api.example.com\n");
        assertTrue(scalar.contains("not string"), scalar);

        ScanConfig empty = load("empty.yaml", "# nothing yet\n");
        assertNull(empty.getTargetUrl());
    }

    @Test
    @DisplayName("Suggestions: case and separators first, then up to two edits, one for short keys")
    void closestKey() {
        List<String> known = List.of("targetUrl", "threads", "host", "port", "outputFormat");
        assertEquals("targetUrl", ConfigKeyCheck.closest("target_url", known));
        assertEquals("targetUrl", ConfigKeyCheck.closest("TARGET-URL", known));
        assertEquals("threads", ConfigKeyCheck.closest("thraeds", known));
        assertEquals("host", ConfigKeyCheck.closest("hots", known));
        assertEquals("outputFormat", ConfigKeyCheck.closest("outptFormt", known));
        assertNull(ConfigKeyCheck.closest("pt", known), "two edits on a short key is too far");
        assertNull(ConfigKeyCheck.closest("target", known));
        assertNull(ConfigKeyCheck.closest("bearerToken", known));
    }
}
