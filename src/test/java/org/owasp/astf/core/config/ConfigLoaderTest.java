package org.owasp.astf.core.config;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.astf.core.EndpointInfo;
import org.owasp.astf.core.result.Severity;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("ConfigLoader Tests")
class ConfigLoaderTest {

    private ConfigLoader loader;

    @BeforeEach
    void setUp() {
        loader = new ConfigLoader();
    }

    // -------------------------------------------------------------------------
    // YAML loading
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("Should load YAML configuration file")
    void testLoadYaml(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                threads: 5
                outputFormat: HTML
                verbose: true
                headers:
                  X-API-Key: secret123
                """;
        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, yaml);

        ScanConfig config = loader.loadFromFile(yamlFile.toString());

        assertNotNull(config);
        assertTrue(config.getTargetUrl().startsWith("https://api.example.com"));
        assertEquals(5, config.getThreads());
        assertEquals(ScanConfig.OutputFormat.HTML, config.getOutputFormat());
        assertTrue(config.isVerbose());
        assertEquals("secret123", config.getHeaders().get("X-API-Key"));
    }
    @Test
    @DisplayName("allowDestructive defaults to false and is read from YAML")
    void testAllowDestructive(@TempDir Path tempDir) throws IOException {
        assertFalse(new ScanConfig().isAllowDestructive(), "destructive checks must be opt-in");

        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, "targetUrl: https://api.example.com\nallowDestructive: true\n");

        assertTrue(loader.loadFromFile(yamlFile.toString()).isAllowDestructive());
    }

    @Test
    @DisplayName("failOn defaults to INFO and is read from YAML, JSON and properties")
    void testFailOn(@TempDir Path tempDir) throws IOException {
        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, "targetUrl: https://api.example.com\n");
        assertEquals(Severity.INFO, loader.loadFromFile(yamlFile.toString()).getFailOnSeverity());

        Files.writeString(yamlFile, "targetUrl: https://api.example.com\nfailOn: high\n");
        assertEquals(Severity.HIGH, loader.loadFromFile(yamlFile.toString()).getFailOnSeverity());

        Path jsonFile = tempDir.resolve("config.json");
        Files.writeString(jsonFile, "{\"targetUrl\": \"https://api.example.com\", \"failOn\": \"CRITICAL\"}");
        assertEquals(Severity.CRITICAL, loader.loadFromFile(jsonFile.toString()).getFailOnSeverity());

        Path propsFile = tempDir.resolve("config.properties");
        Files.writeString(propsFile, "targetUrl=https://api.example.com\nfailOn=Medium\n");
        assertEquals(Severity.MEDIUM, loader.loadFromFile(propsFile.toString()).getFailOnSeverity());
    }

    @Test
    @DisplayName("An invalid failOn value fails the load instead of silently changing the exit code")
    void testInvalidFailOn(@TempDir Path tempDir) throws IOException {
        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, "targetUrl: https://api.example.com\nfailOn: hihg\n");

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> loader.loadFromFile(yamlFile.toString()));
        assertTrue(e.getMessage().contains("hihg"), e.getMessage());
    }

    @Test
    @DisplayName("Should load .yml extension as YAML")
    void testLoadYmlExtension(@TempDir Path tempDir) throws IOException {
        String yaml = "targetUrl: https://api.example.com\n";
        Path ymlFile = tempDir.resolve("config.yml");
        Files.writeString(ymlFile, yaml);

        ScanConfig config = loader.loadFromFile(ymlFile.toString());

        assertTrue(config.getTargetUrl().startsWith("https://api.example.com"));
    }

    @Test
    @DisplayName("Should load proxy settings from YAML")
    void testLoadYamlProxySettings(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                proxy:
                  host: proxy.corp.com
                  port: 3128
                  username: proxyuser
                  password: proxypass
                """;
        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, yaml);

        ScanConfig config = loader.loadFromFile(yamlFile.toString());

        assertEquals("proxy.corp.com", config.getProxyHost());
        assertEquals(3128, config.getProxyPort());
        assertEquals("proxyuser", config.getProxyUsername());
        assertEquals("proxypass", config.getProxyPassword());
    }

    @Test
    @DisplayName("Should load test case selection from YAML")
    void testLoadTestCaseSelection(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                enableTestCases:
                  - ASTF-API1-2023
                  - ASTF-API2-2023
                disableTestCases:
                  - ASTF-API10-2023
                """;
        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, yaml);

        ScanConfig config = loader.loadFromFile(yamlFile.toString());

        assertEquals(2, config.getEnabledTestCaseIds().size());
        assertTrue(config.getEnabledTestCaseIds().contains("ASTF-API1-2023"));
        assertEquals(1, config.getDisabledTestCaseIds().size());
        assertTrue(config.getDisabledTestCaseIds().contains("ASTF-API10-2023"));
    }

    // -------------------------------------------------------------------------
    // JSON loading
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("Should load JSON configuration file")
    void testLoadJson(@TempDir Path tempDir) throws IOException {
        String json = """
                {
                  "targetUrl": "https://api.example.com",
                  "threads": 20,
                  "outputFormat": "SARIF",
                  "timeoutMinutes": 60
                }
                """;
        Path jsonFile = tempDir.resolve("config.json");
        Files.writeString(jsonFile, json);

        ScanConfig config = loader.loadFromFile(jsonFile.toString());

        assertTrue(config.getTargetUrl().startsWith("https://api.example.com"));
        assertEquals(20, config.getThreads());
        assertEquals(ScanConfig.OutputFormat.SARIF, config.getOutputFormat());
        assertEquals(60, config.getTimeoutMinutes());
    }

    @Test
    @DisplayName("Should load proxy and basic auth from JSON")
    void testLoadJsonProxyAndAuth(@TempDir Path tempDir) throws IOException {
        String json = """
                {
                  "targetUrl": "https://api.example.com",
                  "proxy": {"host": "proxy.corp.com", "port": 8080},
                  "basicAuth": {"username": "user", "password": "pass"}
                }
                """;
        Path jsonFile = tempDir.resolve("config.json");
        Files.writeString(jsonFile, json);

        ScanConfig config = loader.loadFromFile(jsonFile.toString());

        assertEquals("proxy.corp.com", config.getProxyHost());
        assertEquals(8080, config.getProxyPort());
        assertEquals("user", config.getBasicAuthUsername());
        assertEquals("pass", config.getBasicAuthPassword());
    }

    // -------------------------------------------------------------------------
    // Properties loading
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("Should load properties configuration file")
    void testLoadProperties(@TempDir Path tempDir) throws IOException {
        String props = """
                targetUrl=https://api.example.com
                threads=3
                outputFormat=XML
                proxy.host=proxy.example.com
                proxy.port=8080
                """;
        Path propsFile = tempDir.resolve("config.properties");
        Files.writeString(propsFile, props);

        ScanConfig config = loader.loadFromFile(propsFile.toString());

        assertTrue(config.getTargetUrl().startsWith("https://api.example.com"));
        assertEquals(3, config.getThreads());
        assertEquals(ScanConfig.OutputFormat.XML, config.getOutputFormat());
        assertEquals("proxy.example.com", config.getProxyHost());
        assertEquals(8080, config.getProxyPort());
    }

    @Test
    @DisplayName("Should load custom headers from properties file")
    void testLoadPropertiesHeaders(@TempDir Path tempDir) throws IOException {
        String props = """
                targetUrl=https://api.example.com
                header.Authorization=Bearer mytoken
                header.X-Custom=value
                """;
        Path propsFile = tempDir.resolve("config.properties");
        Files.writeString(propsFile, props);

        ScanConfig config = loader.loadFromFile(propsFile.toString());

        assertEquals("Bearer mytoken", config.getHeaders().get("Authorization"));
        assertEquals("value", config.getHeaders().get("X-Custom"));
    }

    // -------------------------------------------------------------------------
    // Endpoint file loading
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("Should load endpoints from text file ignoring comments")
    void testLoadEndpointsFromFile(@TempDir Path tempDir) throws IOException {
        String content = """
                # Comment line
                GET /api/users
                POST /api/users
                GET /api/products
                """;
        Path endpointsFile = tempDir.resolve("endpoints.txt");
        Files.writeString(endpointsFile, content);

        List<EndpointInfo> endpoints = loader.loadEndpointsFromFile(endpointsFile.toString());

        assertEquals(3, endpoints.size());
        assertEquals("GET", endpoints.get(0).getMethod());
        assertEquals("/api/users", endpoints.get(0).getPath());
        assertEquals("POST", endpoints.get(1).getMethod());
    }

    @Test
    @DisplayName("Should upper-case the method of an endpoint read from a text file")
    void testLoadEndpointsFromFileUpperCasesMethod(@TempDir Path tempDir) throws IOException {
        Path endpointsFile = tempDir.resolve("endpoints.txt");
        Files.writeString(endpointsFile, "post /api/Webhooks\nDelete /api/users/1\n");

        List<EndpointInfo> endpoints = loader.loadEndpointsFromFile(endpointsFile.toString());

        assertEquals(2, endpoints.size());
        assertEquals("POST", endpoints.get(0).getMethod());
        assertEquals("/api/Webhooks", endpoints.get(0).getPath());
        assertEquals("DELETE", endpoints.get(1).getMethod());
    }

    @Test
    @DisplayName("Should throw IOException for missing endpoint file")
    void testMissingEndpointFile() {
        assertThrows(IOException.class,
                () -> loader.loadEndpointsFromFile("/nonexistent/endpoints.txt"));
    }

    // -------------------------------------------------------------------------
    // REQ-002: endpointsFile YAML key
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("REQ-002: Should load endpoints via endpointsFile YAML key")
    void testLoadEndpointsViaYamlKey(@TempDir Path tempDir) throws IOException {
        String endpointsContent = """
                GET /api/v1/users
                POST /api/v1/users
                DELETE /api/v1/users/{id}
                """;
        Path endpointsFile = tempDir.resolve("endpoints.txt");
        Files.writeString(endpointsFile, endpointsContent);

        String yaml = "targetUrl: https://api.example.com\n" +
                      "endpointsFile: " + endpointsFile.toString().replace("\\", "/") + "\n";
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(3, config.getEndpoints().size());
        assertEquals("GET",  config.getEndpoints().get(0).getMethod());
        assertEquals("/api/v1/users", config.getEndpoints().get(0).getPath());
        assertEquals("POST", config.getEndpoints().get(1).getMethod());
        assertEquals("DELETE", config.getEndpoints().get(2).getMethod());
    }

    @Test
    @DisplayName("REQ-002: Should warn and continue when endpointsFile path does not exist")
    void testMissingEndpointsFileYamlKey(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                endpointsFile: /nonexistent/endpoints.txt
                """;
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        // Should not throw — logs a warning and continues with empty endpoint list
        ScanConfig config = loader.loadFromFile(configFile.toString());
        assertNotNull(config);
        assertTrue(config.getEndpoints().isEmpty());
    }

    // -------------------------------------------------------------------------
    // REQ-003: inline endpoints YAML block
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("REQ-003: Should load inline endpoints array from YAML config")
    void testLoadInlineEndpoints(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                endpoints:
                  - path: /api/v1/users
                    method: GET
                  - path: /api/v1/users/{id}
                    method: DELETE
                  - path: /api/v1/orders
                """;
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(3, config.getEndpoints().size());
        assertEquals("GET",    config.getEndpoints().get(0).getMethod());
        assertEquals("/api/v1/users", config.getEndpoints().get(0).getPath());
        assertEquals("DELETE", config.getEndpoints().get(1).getMethod());
        // method defaults to GET when omitted
        assertEquals("GET",    config.getEndpoints().get(2).getMethod());
        assertEquals("/api/v1/orders", config.getEndpoints().get(2).getPath());
    }

    @Test
    @DisplayName("REQ-003: Inline endpoints entry without path should be skipped")
    void testInlineEndpointMissingPath(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                endpoints:
                  - path: /api/v1/users
                    method: GET
                  - method: POST
                """;
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        // Entry without path is skipped; only the valid one is loaded
        assertEquals(1, config.getEndpoints().size());
        assertEquals("/api/v1/users", config.getEndpoints().get(0).getPath());
    }

    @Test
    @DisplayName("REQ-006: Inline endpoints take precedence over endpointsFile when both are set")
    void testInlineEndpointsTakePrecedenceOverEndpointsFile(@TempDir Path tempDir) throws IOException {
        String fileContent = "GET /from-file\n";
        Path endpointsFile = tempDir.resolve("endpoints.txt");
        Files.writeString(endpointsFile, fileContent);

        String yaml = "targetUrl: https://api.example.com\n" +
                      "endpointsFile: " + endpointsFile.toString().replace("\\", "/") + "\n" +
                      "endpoints:\n" +
                      "  - path: /from-inline\n" +
                      "    method: POST\n";
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        // Inline wins
        assertEquals(1, config.getEndpoints().size());
        assertEquals("/from-inline", config.getEndpoints().get(0).getPath());
        assertEquals("POST", config.getEndpoints().get(0).getMethod());
    }

    // -------------------------------------------------------------------------
    // auth flag on inline endpoints
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("auth: false marks endpoint as not requiring authentication")
    void testInlineEndpointAuthFalse(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                endpoints:
                  - { path: /api/info,           method: GET, auth: false }
                  - { path: /api/v1/users,        method: GET }
                  - { path: /api/v1/settings.public, method: GET, auth: false }
                """;
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(3, config.getEndpoints().size());
        assertFalse(config.getEndpoints().get(0).isRequiresAuthentication(),
                "/api/info marked auth:false should have requiresAuthentication=false");
        assertTrue(config.getEndpoints().get(1).isRequiresAuthentication(),
                "/api/v1/users with no auth flag should default to requiresAuthentication=true");
        assertFalse(config.getEndpoints().get(2).isRequiresAuthentication(),
                "/api/v1/settings.public marked auth:false should have requiresAuthentication=false");
    }

    @Test
    @DisplayName("requiresAuthentication: false is accepted as long-form alias for auth: false")
    void testInlineEndpointRequiresAuthenticationFalse(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                endpoints:
                  - path: /api/public
                    method: GET
                    requiresAuthentication: false
                  - path: /api/protected
                    method: GET
                    requiresAuthentication: true
                """;
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(2, config.getEndpoints().size());
        assertFalse(config.getEndpoints().get(0).isRequiresAuthentication(),
                "requiresAuthentication: false should map to requiresAuthentication=false");
        assertTrue(config.getEndpoints().get(1).isRequiresAuthentication(),
                "requiresAuthentication: true should map to requiresAuthentication=true");
    }

    @Test
    @DisplayName("auth flag defaults to true when omitted from inline endpoint")
    void testInlineEndpointAuthDefaultsToTrue(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                endpoints:
                  - { path: /api/v1/users, method: GET }
                """;
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(1, config.getEndpoints().size());
        assertTrue(config.getEndpoints().get(0).isRequiresAuthentication(),
                "Endpoint without auth flag must default to requiresAuthentication=true");
    }

    // -------------------------------------------------------------------------
    // requestBody on inline endpoints (#125)
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("requestBody string on a YAML inline endpoint is passed to EndpointInfo")
    void testInlineEndpointRequestBodyStringYaml(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                endpoints:
                  - path: /community/api/v2/coupon/validate-coupon
                    method: POST
                    requestBody: '{"coupon_code": "TRAC075", "amount": 75}'
                """;
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(1, config.getEndpoints().size());
        EndpointInfo endpoint = config.getEndpoints().get(0);
        assertEquals("POST", endpoint.getMethod());
        assertEquals("{\"coupon_code\": \"TRAC075\", \"amount\": 75}", endpoint.getRequestBody());
    }

    @Test
    @DisplayName("requestBody mapping on a YAML inline endpoint is serialized to a JSON string")
    void testInlineEndpointRequestBodyObjectYaml(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                endpoints:
                  - path: /community/api/v2/coupon/validate-coupon
                    method: POST
                    requestBody:
                      coupon_code: TRAC075
                      amount: 75
                      conversion_params:
                        - source
                        - target
                """;
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(1, config.getEndpoints().size());
        assertEquals("{\"coupon_code\":\"TRAC075\",\"amount\":75,\"conversion_params\":[\"source\",\"target\"]}",
                config.getEndpoints().get(0).getRequestBody());
    }

    @Test
    @DisplayName("requestBody string on a JSON inline endpoint is passed to EndpointInfo")
    void testInlineEndpointRequestBodyStringJson(@TempDir Path tempDir) throws IOException {
        String json = """
                {
                  "targetUrl": "https://api.example.com",
                  "endpoints": [
                    {"path": "/api/v1/users", "method": "POST",
                     "requestBody": "{\\"username\\": \\"alice\\"}"}
                  ]
                }
                """;
        Path configFile = tempDir.resolve("config.json");
        Files.writeString(configFile, json);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(1, config.getEndpoints().size());
        assertEquals("{\"username\": \"alice\"}", config.getEndpoints().get(0).getRequestBody());
    }

    @Test
    @DisplayName("requestBody object on a JSON inline endpoint is serialized to a JSON string")
    void testInlineEndpointRequestBodyObjectJson(@TempDir Path tempDir) throws IOException {
        String json = """
                {
                  "targetUrl": "https://api.example.com",
                  "endpoints": [
                    {"path": "/api/v1/users", "method": "POST",
                     "requestBody": {"username": "alice", "age": 30, "admin": false}}
                  ]
                }
                """;
        Path configFile = tempDir.resolve("config.json");
        Files.writeString(configFile, json);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(1, config.getEndpoints().size());
        assertEquals("{\"username\":\"alice\",\"age\":30,\"admin\":false}",
                config.getEndpoints().get(0).getRequestBody());
    }

    @Test
    @DisplayName("Inline endpoint without requestBody keeps a null body")
    void testInlineEndpointWithoutRequestBody(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                endpoints:
                  - path: /api/v1/users
                    method: POST
                  - path: /api/v1/orders
                    method: POST
                    requestBody: null
                """;
        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, yaml);
        String json = """
                {
                  "targetUrl": "https://api.example.com",
                  "endpoints": [{"path": "/api/v1/users", "method": "POST"}]
                }
                """;
        Path jsonFile = tempDir.resolve("config.json");
        Files.writeString(jsonFile, json);

        ScanConfig yamlConfig = loader.loadFromFile(yamlFile.toString());
        ScanConfig jsonConfig = loader.loadFromFile(jsonFile.toString());

        assertEquals(2, yamlConfig.getEndpoints().size());
        assertNull(yamlConfig.getEndpoints().get(0).getRequestBody());
        assertNull(yamlConfig.getEndpoints().get(1).getRequestBody());
        assertEquals("application/json", yamlConfig.getEndpoints().get(0).getContentType());
        assertTrue(yamlConfig.getEndpoints().get(0).isRequiresAuthentication());
        assertEquals(1, jsonConfig.getEndpoints().size());
        assertNull(jsonConfig.getEndpoints().get(0).getRequestBody());
    }

    @Test
    @DisplayName("requestBody of an unsupported type is ignored without dropping the endpoint")
    void testInlineEndpointRequestBodyUnsupportedType(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                endpoints:
                  - path: /api/v1/users
                    method: POST
                    requestBody: 42
                """;
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(1, config.getEndpoints().size());
        assertNull(config.getEndpoints().get(0).getRequestBody());
    }

    @Test
    @DisplayName("endpointsFile entries still have no request body")
    void testEndpointsFileHasNoRequestBody(@TempDir Path tempDir) throws IOException {
        Path endpointsFile = tempDir.resolve("endpoints.txt");
        Files.writeString(endpointsFile, "POST /api/v1/users\n");

        String yaml = "targetUrl: https://api.example.com\n" +
                      "endpointsFile: " + endpointsFile.toString().replace("\\", "/") + "\n";
        Path configFile = tempDir.resolve("config.yaml");
        Files.writeString(configFile, yaml);

        ScanConfig config = loader.loadFromFile(configFile.toString());

        assertEquals(1, config.getEndpoints().size());
        assertNull(config.getEndpoints().get(0).getRequestBody());
    }

    // -------------------------------------------------------------------------
    // System properties
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("Should apply system properties with prefix")
    void testLoadFromSystemProperties() {
        System.setProperty("astf.targeturl", "https://sysprop.example.com");
        System.setProperty("astf.verbose", "true");
        System.setProperty("astf.threads", "7");
        System.setProperty("astf.failon", "low");
        try {
            ScanConfig config = new ScanConfig();
            loader.loadFromSystemProperties("astf.", config);

            assertEquals("https://sysprop.example.com/", config.getTargetUrl());
            assertTrue(config.isVerbose());
            assertEquals(7, config.getThreads());
            assertEquals(Severity.LOW, config.getFailOnSeverity());
        } finally {
            System.clearProperty("astf.targeturl");
            System.clearProperty("astf.verbose");
            System.clearProperty("astf.threads");
            System.clearProperty("astf.failon");
        }
    }

    // -------------------------------------------------------------------------
    // Error handling
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("Should throw IOException for non-existent file")
    void testMissingFile() {
        assertThrows(IOException.class,
                () -> loader.loadFromFile("/nonexistent/path/config.yaml"));
    }

    @Test
    @DisplayName("Should throw IOException for unsupported file format")
    void testUnsupportedFormat(@TempDir Path tempDir) throws IOException {
        Path txtFile = tempDir.resolve("config.txt");
        Files.writeString(txtFile, "targetUrl=https://api.example.com");

        assertThrows(IOException.class, () -> loader.loadFromFile(txtFile.toString()));
    }

    @Test
    @DisplayName("Should keep default output format when YAML contains invalid value")
    void testInvalidOutputFormat(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                outputFormat: INVALID_FORMAT
                """;
        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, yaml);

        ScanConfig config = loader.loadFromFile(yamlFile.toString());

        assertNotNull(config);
        assertEquals(ScanConfig.OutputFormat.JSON, config.getOutputFormat());
    }

    @Test
    @DisplayName("Should read scopeHosts and followRedirects from YAML")
    void testScopeHostsAndFollowRedirectsYaml(@TempDir Path tempDir) throws IOException {
        String yaml = """
                targetUrl: https://api.example.com
                followRedirects: false
                scopeHosts:
                  - auth.example.com
                  - "files.example.com:8443"
                """;
        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, yaml);

        ScanConfig config = loader.loadFromFile(yamlFile.toString());

        assertFalse(config.isFollowRedirects());
        assertEquals(List.of("auth.example.com", "files.example.com:8443"), config.getScopeHosts());
    }

    @Test
    @DisplayName("Should read scopeHosts and followRedirects from a properties file")
    void testScopeHostsAndFollowRedirectsProperties(@TempDir Path tempDir) throws IOException {
        Path props = tempDir.resolve("config.properties");
        Files.writeString(props, """
                targetUrl=https://api.example.com
                followRedirects=false
                scopeHosts=auth.example.com, files.example.com:8443
                """);

        ScanConfig config = loader.loadFromFile(props.toString());

        assertFalse(config.isFollowRedirects());
        assertEquals(List.of("auth.example.com", "files.example.com:8443"), config.getScopeHosts());
    }

    @Test
    @DisplayName("followRedirects defaults to true and scopeHosts to empty")
    void testScopeDefaults(@TempDir Path tempDir) throws IOException {
        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, "targetUrl: https://api.example.com\n");

        ScanConfig config = loader.loadFromFile(yamlFile.toString());

        assertTrue(config.isFollowRedirects());
        assertTrue(config.getScopeHosts().isEmpty());
    }

    @Test
    @DisplayName("Should read adminToken from YAML configuration")
    void testLoadYamlAdminToken(@TempDir Path tempDir) throws IOException {
        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, "targetUrl: https://api.example.com\nadminToken: admin-abc\n");

        ScanConfig config = loader.loadFromFile(yamlFile.toString());

        assertEquals("admin-abc", config.getAdminToken());
    }

    @Test
    @DisplayName("Should read adminToken from properties configuration")
    void testLoadPropertiesAdminToken(@TempDir Path tempDir) throws IOException {
        Path propsFile = tempDir.resolve("config.properties");
        Files.writeString(propsFile, "targetUrl=https://api.example.com\nadminToken=admin-abc\n");

        assertEquals("admin-abc", loader.loadFromFile(propsFile.toString()).getAdminToken());
    }

    @Test
    @DisplayName("Evidence settings are off by default and read from YAML and properties")
    void testEvidenceSettings(@TempDir Path tempDir) throws IOException {
        ScanConfig defaults = new ScanConfig();
        assertNull(defaults.getEvidenceLogFile());
        assertNull(defaults.getEvidenceHarFile());
        assertFalse(defaults.isEvidenceIncludeSecrets(), "secrets must be redacted unless asked otherwise");

        Path yamlFile = tempDir.resolve("config.yaml");
        Files.writeString(yamlFile, """
                targetUrl: https://api.example.com
                evidenceLog: " scan.jsonl "
                evidenceHar: scan.har
                evidenceIncludeSecrets: true
                """);
        ScanConfig yaml = loader.loadFromFile(yamlFile.toString());
        assertEquals("scan.jsonl", yaml.getEvidenceLogFile());
        assertEquals("scan.har", yaml.getEvidenceHarFile());
        assertTrue(yaml.isEvidenceIncludeSecrets());

        Path propsFile = tempDir.resolve("config.properties");
        Files.writeString(propsFile, "targetUrl=https://api.example.com\nevidenceLog=scan.jsonl\nevidenceHar=\n");
        ScanConfig props = loader.loadFromFile(propsFile.toString());
        assertEquals("scan.jsonl", props.getEvidenceLogFile());
        assertNull(props.getEvidenceHarFile(), "a blank value means no file");
        assertFalse(props.isEvidenceIncludeSecrets());
    }
}
