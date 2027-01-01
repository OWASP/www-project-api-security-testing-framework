package org.owasp.astf.core.config;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.function.Function;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.EndpointInfo;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

/**
 * Loads configuration from various sources such as files, environment variables,
 * and command-line arguments.
 * <p>
 * This class provides methods to:
 * <ul>
 *   <li>Load configuration from YAML/JSON files</li>
 *   <li>Load configuration from properties files</li>
 *   <li>Load configuration from environment variables</li>
 *   <li>Load endpoints from text files</li>
 *   <li>Merge configurations from multiple sources</li>
 * </ul>
 * </p>
 */
public class ConfigLoader {
    private static final Logger logger = LogManager.getLogger(ConfigLoader.class);

    private final ObjectMapper jsonMapper;
    private final ObjectMapper yamlMapper;
    private final EnvironmentSubstitutor substitutor;

    /**
     * Creates a new configuration loader that resolves {@code $(NAME)} placeholders
     * from the process environment.
     */
    public ConfigLoader() {
        this(System::getenv);
    }

    /**
     * Creates a configuration loader with a custom variable source.
     *
     * @param environment Resolves a variable name to its value, or null when it is not set
     */
    ConfigLoader(Function<String, String> environment) {
        this.substitutor = new EnvironmentSubstitutor(environment);
        this.jsonMapper = new ObjectMapper();
        this.yamlMapper = new ObjectMapper(new YAMLFactory());
    }

    /**
     * Loads a configuration from a YAML, JSON or properties file.
     * <p>
     * String values may reference environment variables as {@code $(NAME)}. A reference to a
     * variable that is not set fails the load; write {@code $$(NAME)} for a literal {@code $(NAME)}.
     * </p>
     *
     * @param filePath The path to the configuration file
     * @return The scan configuration
     * @throws IOException If the file cannot be read or parsed, or references an unset variable
     */
    public ScanConfig loadFromFile(String filePath) throws IOException {
        File file = new File(filePath);
        if (!file.exists() || !file.isFile()) {
            throw new IOException("Configuration file not found: " + filePath);
        }

        ScanConfig config = new ScanConfig();

        // Determine file type by extension
        if (filePath.endsWith(".yaml") || filePath.endsWith(".yml")) {
            JsonNode root = yamlMapper.readTree(file);
            substitutor.substitute(root);
            parseJsonConfig(root, config);
        } else if (filePath.endsWith(".json")) {
            JsonNode root = jsonMapper.readTree(file);
            substitutor.substitute(root);
            parseJsonConfig(root, config);
        } else if (filePath.endsWith(".properties")) {
            Properties props = new Properties();
            try (FileInputStream fis = new FileInputStream(file)) {
                props.load(fis);
            }
            for (String key : props.stringPropertyNames()) {
                props.setProperty(key, substitutor.substitute(props.getProperty(key), key));
            }
            parsePropertiesConfig(props, config);
        } else {
            throw new IOException("Unsupported configuration file format: " + filePath);
        }

        logger.info("Loaded configuration from file: {}", filePath);
        return config;
    }

    /**
     * Loads endpoints from a text file.
     *
     * @param filePath The path to the endpoints file
     * @return A list of endpoints
     * @throws IOException If the file cannot be read
     */
    public List<EndpointInfo> loadEndpointsFromFile(String filePath) throws IOException {
        File file = new File(filePath);
        if (!file.exists() || !file.isFile()) {
            throw new IOException("Endpoints file not found: " + filePath);
        }

        List<EndpointInfo> endpoints = new ArrayList<>();
        List<String> lines = Files.readAllLines(Paths.get(filePath));

        for (String line : lines) {
            // Skip comments and empty lines
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }

            String[] parts = line.split("\\s+", 2);
            if (parts.length == 2) {
                String method = parts[0].trim().toUpperCase(Locale.ROOT);
                String path = parts[1].trim();
                endpoints.add(new EndpointInfo(path, method));
            } else {
                logger.warn("Invalid endpoint format: {}. Expected 'METHOD PATH'", line);
            }
        }

        logger.info("Loaded {} endpoints from file: {}", endpoints.size(), filePath);
        return endpoints;
    }

    /**
     * Loads configuration from environment variables.
     *
     * @param prefix The prefix for environment variables (e.g., "ASTF_")
     * @param config The configuration to update
     */
    public void loadFromEnvironment(String prefix, ScanConfig config) {
        Map<String, String> env = System.getenv();

        // Process environment variables with the specified prefix
        for (Map.Entry<String, String> entry : env.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();

            if (key.startsWith(prefix)) {
                String configKey = key.substring(prefix.length()).toLowerCase();
                applyConfigValue(config, configKey, value);
            }
        }

        logger.info("Loaded configuration from environment variables with prefix: {}", prefix);
    }

    /**
     * Loads configuration from system properties.
     *
     * @param prefix The prefix for system properties (e.g., "astf.")
     * @param config The configuration to update
     */
    public void loadFromSystemProperties(String prefix, ScanConfig config) {
        Properties sysProps = System.getProperties();

        // Process system properties with the specified prefix
        for (String key : sysProps.stringPropertyNames()) {
            if (key.startsWith(prefix)) {
                String configKey = key.substring(prefix.length()).toLowerCase();
                String value = sysProps.getProperty(key);
                applyConfigValue(config, configKey, value);
            }
        }

        logger.info("Loaded configuration from system properties with prefix: {}", prefix);
    }

    /**
     * Parses a JSON/YAML configuration.
     *
     * @param root The root JSON node
     * @param config The configuration to update
     */
    private void parseJsonConfig(JsonNode root, ScanConfig config) {
        // Basic settings
        if (root.has("targetUrl")) {
            config.setTargetUrl(root.get("targetUrl").asText());
        }

        if (root.has("outputFile")) {
            config.setOutputFile(root.get("outputFile").asText());
        }

        if (root.has("outputFormat")) {
            String format = root.get("outputFormat").asText().toUpperCase();
            try {
                config.setOutputFormat(ScanConfig.OutputFormat.valueOf(format));
            } catch (IllegalArgumentException e) {
                logger.warn("Invalid output format: {}. Using default: {}", format, config.getOutputFormat());
            }
        }

        if (root.has("threads")) {
            config.setThreads(root.get("threads").asInt());
        }

        if (root.has("timeoutMinutes")) {
            config.setTimeoutMinutes(root.get("timeoutMinutes").asInt());
        }

        if (root.has("discoveryEnabled")) {
            config.setDiscoveryEnabled(root.get("discoveryEnabled").asBoolean());
        }

        if (root.has("openApiSpec") && !root.get("openApiSpec").asText().isBlank()) {
            config.setOpenApiSpec(root.get("openApiSpec").asText().trim());
        }

        if (root.has("evidenceLog") && !root.get("evidenceLog").asText().isBlank()) {
            config.setEvidenceLogFile(root.get("evidenceLog").asText().trim());
        }

        if (root.has("evidenceHar") && !root.get("evidenceHar").asText().isBlank()) {
            config.setEvidenceHarFile(root.get("evidenceHar").asText().trim());
        }

        if (root.has("evidenceIncludeSecrets")) {
            config.setEvidenceIncludeSecrets(root.get("evidenceIncludeSecrets").asBoolean());
        }

        if (root.has("allowDestructive")) {
            config.setAllowDestructive(root.get("allowDestructive").asBoolean());
        }

        if (root.has("verbose")) {
            config.setVerbose(root.get("verbose").asBoolean());
        }

        if (root.has("failOn")) {
            config.setFailOnSeverity(ScanConfig.parseFailOnSeverity(root.get("failOn").asText()));
        }

        if (root.has("followRedirects")) {
            config.setFollowRedirects(root.get("followRedirects").asBoolean(true));
        }

        // Extra hosts allowed to receive credentials besides the target: a list, or one
        // comma-separated string.
        if (root.has("scopeHosts")) {
            JsonNode scope = root.get("scopeHosts");
            if (scope.isArray()) {
                List<String> hosts = new ArrayList<>();
                scope.forEach(node -> {
                    if (!node.asText().isBlank()) {
                        hosts.add(node.asText().trim());
                    }
                });
                config.setScopeHosts(hosts);
            } else if (scope.isTextual()) {
                config.setScopeHosts(splitList(scope.asText()));
            }
        }

        // Headers
        if (root.has("headers") && root.get("headers").isObject()) {
            JsonNode headers = root.get("headers");
            headers.fields().forEachRemaining(entry -> {
                config.addHeader(entry.getKey(), entry.getValue().asText());
            });
        }

        // Proxy settings
        if (root.has("proxy")) {
            JsonNode proxy = root.get("proxy");
            if (proxy.has("host")) {
                config.setProxyHost(proxy.get("host").asText());
            }
            if (proxy.has("port")) {
                config.setProxyPort(proxy.get("port").asInt());
            }
            if (proxy.has("username")) {
                config.setProxyUsername(proxy.get("username").asText());
            }
            if (proxy.has("password")) {
                config.setProxyPassword(proxy.get("password").asText());
            }
        }

        // Basic auth
        if (root.has("basicAuth")) {
            JsonNode basicAuth = root.get("basicAuth");
            if (basicAuth.has("username")) {
                config.setBasicAuthUsername(basicAuth.get("username").asText());
            }
            if (basicAuth.has("password")) {
                config.setBasicAuthPassword(basicAuth.get("password").asText());
            }
        }

        if (root.has("adminToken") && !root.get("adminToken").isNull()) {
            config.setAdminToken(root.get("adminToken").asText());
        }

        // Endpoint input — REQ-002: endpointsFile YAML key
        // REQ-006 precedence: endpointsFile < inline endpoints (inline wins if both present)
        if (root.has("endpointsFile")) {
            String filePath = root.get("endpointsFile").asText();
            try {
                List<EndpointInfo> fileEndpoints = loadEndpointsFromFile(filePath);
                config.setEndpoints(fileEndpoints);
                logger.info("Loaded {} endpoints from endpointsFile: {}", fileEndpoints.size(), filePath);
            } catch (IOException e) {
                logger.warn("Could not load endpointsFile '{}': {}", filePath, e.getMessage());
            }
        }

        // REQ-003: inline endpoints array — takes precedence over endpointsFile (REQ-006)
        if (root.has("endpoints") && root.get("endpoints").isArray()) {
            List<EndpointInfo> inlineEndpoints = new ArrayList<>();
            root.get("endpoints").forEach(node -> {
                String path = node.has("path") ? node.get("path").asText() : null;
                if (path == null || path.isBlank()) {
                    logger.warn("Skipping inline endpoint with missing or blank path: {}", node);
                    return;
                }
                String method = node.has("method") ? node.get("method").asText().toUpperCase() : "GET";

                // Support explicit auth flag: auth: false OR requiresAuthentication: false
                // Defaults to true so that unmarked endpoints are tested for auth controls.
                boolean requiresAuth = true;
                if (node.has("auth")) {
                    requiresAuth = node.get("auth").asBoolean(true);
                } else if (node.has("requiresAuthentication")) {
                    requiresAuth = node.get("requiresAuthentication").asBoolean(true);
                }

                String requestBody = parseInlineRequestBody(node, path);

                inlineEndpoints.add(new EndpointInfo(path, method, "application/json", requestBody, requiresAuth));
            });
            if (!inlineEndpoints.isEmpty()) {
                if (!config.getEndpoints().isEmpty()) {
                    logger.warn("Both 'endpoints' (inline) and 'endpointsFile' are specified — " +
                                "inline endpoints take precedence (endpointsFile ignored)");
                }
                config.setEndpoints(inlineEndpoints);
                logger.info("Loaded {} inline endpoints from config", inlineEndpoints.size());
            }
        }

        // Test case configuration
        if (root.has("enableTestCases") && root.get("enableTestCases").isArray()) {
            JsonNode enableTests = root.get("enableTestCases");
            List<String> enabledTestCaseIds = new ArrayList<>();
            enableTests.forEach(node -> enabledTestCaseIds.add(node.asText()));
            config.setEnabledTestCaseIds(enabledTestCaseIds);
        }

        if (root.has("disableTestCases") && root.get("disableTestCases").isArray()) {
            JsonNode disableTests = root.get("disableTestCases");
            List<String> disabledTestCaseIds = new ArrayList<>();
            disableTests.forEach(node -> disabledTestCaseIds.add(node.asText()));
            config.setDisabledTestCaseIds(disabledTestCaseIds);
        }
    }

    /**
     * Reads the optional {@code requestBody} field of an inline endpoint entry.
     * <p>
     * A string value is used as-is. An object or array value is serialized to a JSON string,
     * so a YAML mapping and a JSON object produce the same body. A missing or null field
     * yields {@code null}, which keeps the previous behavior.
     * </p>
     *
     * @param node The inline endpoint node
     * @param path The endpoint path, used for logging
     * @return The request body, or null if none was given
     */
    private String parseInlineRequestBody(JsonNode node, String path) {
        JsonNode body = node.get("requestBody");
        if (body == null || body.isNull()) {
            return null;
        }
        if (body.isTextual()) {
            return body.asText();
        }
        if (body.isContainerNode()) {
            try {
                return jsonMapper.writeValueAsString(body);
            } catch (IOException e) {
                logger.warn("Could not serialize requestBody for inline endpoint {}: {}", path, e.getMessage());
                return null;
            }
        }
        logger.warn("Ignoring requestBody for inline endpoint {}: expected a string or object, got {}",
                path, body.getNodeType());
        return null;
    }

    /**
     * Parses a properties configuration.
     *
     * @param props The properties
     * @param config The configuration to update
     */
    private void parsePropertiesConfig(Properties props, ScanConfig config) {
        // Basic settings
        if (props.containsKey("targetUrl")) {
            config.setTargetUrl(props.getProperty("targetUrl"));
        }

        if (props.containsKey("outputFile")) {
            config.setOutputFile(props.getProperty("outputFile"));
        }

        if (props.containsKey("outputFormat")) {
            String format = props.getProperty("outputFormat").toUpperCase();
            try {
                config.setOutputFormat(ScanConfig.OutputFormat.valueOf(format));
            } catch (IllegalArgumentException e) {
                logger.warn("Invalid output format: {}. Using default: {}", format, config.getOutputFormat());
            }
        }

        if (props.containsKey("threads")) {
            config.setThreads(Integer.parseInt(props.getProperty("threads")));
        }

        if (props.containsKey("timeoutMinutes")) {
            config.setTimeoutMinutes(Integer.parseInt(props.getProperty("timeoutMinutes")));
        }

        if (props.containsKey("discoveryEnabled")) {
            config.setDiscoveryEnabled(Boolean.parseBoolean(props.getProperty("discoveryEnabled")));
        }

        if (props.containsKey("evidenceLog") && !props.getProperty("evidenceLog").isBlank()) {
            config.setEvidenceLogFile(props.getProperty("evidenceLog").trim());
        }

        if (props.containsKey("evidenceHar") && !props.getProperty("evidenceHar").isBlank()) {
            config.setEvidenceHarFile(props.getProperty("evidenceHar").trim());
        }

        if (props.containsKey("evidenceIncludeSecrets")) {
            config.setEvidenceIncludeSecrets(Boolean.parseBoolean(props.getProperty("evidenceIncludeSecrets").trim()));
        }

        if (props.containsKey("allowDestructive")) {
            config.setAllowDestructive(Boolean.parseBoolean(props.getProperty("allowDestructive")));
        }

        if (props.containsKey("verbose")) {
            config.setVerbose(Boolean.parseBoolean(props.getProperty("verbose")));
        }

        if (props.containsKey("failOn")) {
            config.setFailOnSeverity(ScanConfig.parseFailOnSeverity(props.getProperty("failOn")));
        }

        if (props.containsKey("followRedirects")) {
            config.setFollowRedirects(Boolean.parseBoolean(props.getProperty("followRedirects").trim()));
        }

        if (props.containsKey("scopeHosts")) {
            config.setScopeHosts(splitList(props.getProperty("scopeHosts")));
        }

        // Headers
        for (String key : props.stringPropertyNames()) {
            if (key.startsWith("header.")) {
                String headerName = key.substring("header.".length());
                config.addHeader(headerName, props.getProperty(key));
            }
        }

        // Proxy settings
        if (props.containsKey("proxy.host")) {
            config.setProxyHost(props.getProperty("proxy.host"));
        }
        if (props.containsKey("proxy.port")) {
            config.setProxyPort(Integer.parseInt(props.getProperty("proxy.port")));
        }
        if (props.containsKey("proxy.username")) {
            config.setProxyUsername(props.getProperty("proxy.username"));
        }
        if (props.containsKey("proxy.password")) {
            config.setProxyPassword(props.getProperty("proxy.password"));
        }

        // Basic auth
        if (props.containsKey("basicAuth.username")) {
            config.setBasicAuthUsername(props.getProperty("basicAuth.username"));
        }
        if (props.containsKey("basicAuth.password")) {
            config.setBasicAuthPassword(props.getProperty("basicAuth.password"));
        }

        if (props.containsKey("adminToken")) {
            config.setAdminToken(props.getProperty("adminToken"));
        }

        // Test case configuration
        if (props.containsKey("enableTestCases")) {
            String enableTests = props.getProperty("enableTestCases");
            String[] testIds = enableTests.split(",");
            List<String> enabledTestCaseIds = new ArrayList<>();
            for (String id : testIds) {
                id = id.trim();
                if (!id.isEmpty()) {
                    enabledTestCaseIds.add(id);
                }
            }
            config.setEnabledTestCaseIds(enabledTestCaseIds);
        }

        if (props.containsKey("disableTestCases")) {
            String disableTests = props.getProperty("disableTestCases");
            String[] testIds = disableTests.split(",");
            List<String> disabledTestCaseIds = new ArrayList<>();
            for (String id : testIds) {
                id = id.trim();
                if (!id.isEmpty()) {
                    disabledTestCaseIds.add(id);
                }
            }
            config.setDisabledTestCaseIds(disabledTestCaseIds);
        }
    }

    private static List<String> splitList(String value) {
        List<String> items = new ArrayList<>();
        if (value == null) {
            return items;
        }
        for (String item : value.split(",")) {
            if (!item.isBlank()) {
                items.add(item.trim());
            }
        }
        return items;
    }

    /**
     * Applies a configuration value to the specified configuration.
     *
     * @param config The configuration to update
     * @param key The configuration key
     * @param value The configuration value
     */
    private void applyConfigValue(ScanConfig config, String key, String value) {
        switch (key) {
            case "targeturl" -> config.setTargetUrl(value);
            case "outputfile" -> config.setOutputFile(value);
            case "outputformat" -> {
                try {
                    config.setOutputFormat(ScanConfig.OutputFormat.valueOf(value.toUpperCase()));
                } catch (IllegalArgumentException e) {
                    logger.warn("Invalid output format: {}. Using default: {}", value, config.getOutputFormat());
                }
            }
            case "threads" -> config.setThreads(Integer.parseInt(value));
            case "timeoutminutes" -> config.setTimeoutMinutes(Integer.parseInt(value));
            case "discoveryenabled" -> config.setDiscoveryEnabled(Boolean.parseBoolean(value));
            case "verbose" -> config.setVerbose(Boolean.parseBoolean(value));
            case "failon" -> config.setFailOnSeverity(ScanConfig.parseFailOnSeverity(value));
            case "followredirects" -> config.setFollowRedirects(Boolean.parseBoolean(value.trim()));
            case "scopehosts" -> config.setScopeHosts(splitList(value));
            case "proxy_host" -> config.setProxyHost(value);
            case "proxy_port" -> config.setProxyPort(Integer.parseInt(value));
            case "proxy_username" -> config.setProxyUsername(value);
            case "proxy_password" -> config.setProxyPassword(value);
            case "basicauth_username" -> config.setBasicAuthUsername(value);
            case "basicauth_password" -> config.setBasicAuthPassword(value);
            case "admintoken" -> config.setAdminToken(value);
            default -> {
                if (key.startsWith("header_")) {
                    String headerName = key.substring("header_".length());
                    config.addHeader(headerName, value);
                } else if (key.equals("enabletestcases")) {
                    String[] testIds = value.split(",");
                    List<String> enabledTestCaseIds = new ArrayList<>();
                    for (String id : testIds) {
                        id = id.trim();
                        if (!id.isEmpty()) {
                            enabledTestCaseIds.add(id);
                        }
                    }
                    config.setEnabledTestCaseIds(enabledTestCaseIds);
                } else if (key.equals("disabletestcases")) {
                    String[] testIds = value.split(",");
                    List<String> disabledTestCaseIds = new ArrayList<>();
                    for (String id : testIds) {
                        id = id.trim();
                        if (!id.isEmpty()) {
                            disabledTestCaseIds.add(id);
                        }
                    }
                    config.setDisabledTestCaseIds(disabledTestCaseIds);
                }
            }
        }
    }
}