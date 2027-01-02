package org.owasp.astf.core.discovery;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.EndpointInfo;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.evidence.EvidenceLog;
import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.http.HttpResponse;
import org.owasp.astf.core.http.SoftNotFoundDetector;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

/**
 * Service responsible for discovering API endpoints through various methods.
 * <p>
 * This class implements multiple discovery strategies:
 * <ul>
 *   <li>OpenAPI/Swagger specification parsing</li>
 *   <li>Common endpoint pattern testing</li>
 *   <li>API root path exploration</li>
 *   <li>Fallback to common endpoints for testing</li>
 * </ul>
 * </p>
 */
public class EndpointDiscoveryService {
    private static final Logger logger = LogManager.getLogger(EndpointDiscoveryService.class);

    private final ScanConfig config;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;

    /**
     * Screens the generic path guesses below against targets that answer 2xx for every unknown
     * path. Without it, one catch-all target turns 8 root guesses x 19 resource guesses into
     * hundreds of endpoints that don't exist — each of which is then re-tested by all 16 test
     * cases, multiplying scan time and crowding real endpoints out of the scan's timeout budget.
     */
    private final SoftNotFoundDetector softNotFoundDetector = new SoftNotFoundDetector();

    // Paths where API specifications are commonly found
    private static final List<String> SPEC_PATHS = List.of(
            "/swagger/v1/swagger.json",
            "/swagger.json",
            "/api-docs",
            "/v2/api-docs",
            "/v3/api-docs",
            "/openapi.json",
            "/swagger/index.html",
            "/.well-known/openapi.json",
            "/openapi/v3/api-docs",
            "/api/swagger.json"
    );

    // Common API root paths to check
    private static final List<String> COMMON_API_ROOTS = List.of(
            "/api",
            "/api/v1",
            "/api/v2",
            "/rest",
            "/service",
            "/services",
            "/v1",
            "/v2"
    );

    // Common resource patterns for APIs
    private static final List<String> COMMON_RESOURCES = List.of(
            "users",
            "accounts",
            "customers",
            "products",
            "orders",
            "items",
            "transactions",
            "auth",
            "login",
            "register",
            "profile",
            "settings",
            "admin",
            "search",
            "comments",
            "posts",
            "articles",
            "categories",
            "tags"
    );

    // Default HTTP methods to test
    private static final List<String> COMMON_METHODS = List.of(
            "GET",
            "POST",
            "PUT",
            "DELETE"
    );

    /**
     * Creates a new endpoint discovery service.
     *
     * @param config The scan configuration
     * @param httpClient The HTTP client for making requests
     */
    public EndpointDiscoveryService(ScanConfig config, HttpClient httpClient) {
        this.config = config;
        this.httpClient = httpClient;
        this.objectMapper = new ObjectMapper();
    }

    /**
     * Discovers API endpoints using multiple strategies.
     *
     * @return A list of discovered endpoints
     */
    public List<EndpointInfo> discoverEndpoints() {
        logger.info("Starting API endpoint discovery for: {}", config.getTargetUrl());
        Set<EndpointInfo> discoveredEndpoints = new HashSet<>();

        try {
            // Strategy 0: a specification the user pointed at. It replaces the search for one, but if
            // it cannot be read the scan carries on with automatic discovery, so a typo in the path
            // never leaves the target untested.
            String configuredSpec = config.getOpenApiSpec();
            if (configuredSpec != null && !configuredSpec.isBlank()) {
                List<EndpointInfo> configured = discoverFromConfiguredSpec(configuredSpec.trim());
                if (!configured.isEmpty()) {
                    logger.info("Found {} endpoints in the specification {}", configured.size(), configuredSpec);
                    return configured;
                }
                if (!config.isDiscoveryEnabled()) {
                    logger.warn("No endpoints could be read from the specification {} and discovery is " +
                            "disabled, so there is nothing to scan.", configuredSpec);
                    return new ArrayList<>();
                }
                logger.warn("No endpoints could be read from the specification {}; falling back to " +
                        "automatic discovery.", configuredSpec);
            }

            // Strategy 1: Try to find and parse OpenAPI/Swagger specifications
            logger.debug("Attempting to discover OpenAPI/Swagger specifications");
            List<EndpointInfo> specEndpoints = discoverFromSpecifications();
            if (!specEndpoints.isEmpty()) {
                logger.info("Found {} endpoints from API specifications", specEndpoints.size());
                discoveredEndpoints.addAll(specEndpoints);
                return new ArrayList<>(discoveredEndpoints);
            }

            // Strategy 2: Explore common API roots
            logger.debug("Exploring common API root paths");
            List<EndpointInfo> rootEndpoints = exploreApiRoots();
            discoveredEndpoints.addAll(rootEndpoints);

            // Strategy 3: Test common resource patterns
            logger.debug("Testing common API resource patterns");
            List<EndpointInfo> resourceEndpoints = testCommonResourcePatterns();
            discoveredEndpoints.addAll(resourceEndpoints);

            if (discoveredEndpoints.isEmpty()) {
                logger.warn("No endpoints discovered through automatic methods. This target does not " +
                        "expose a recognizable OpenAPI/Swagger spec and none of the generic path guesses " +
                        "resolved to a real endpoint — coverage from the fallback list below will likely " +
                        "be minimal. For accurate results, supply the target's real routes with " +
                        "--endpoints-file (one 'METHOD /path' per line) or --config.");
                // Fallback strategy: Use common endpoints for testing
                logger.info("Using fallback common endpoints for testing");
                discoveredEndpoints.addAll(getFallbackEndpoints());
            } else {
                logger.info("Discovered {} unique endpoints", discoveredEndpoints.size());
            }

        } catch (Exception e) {
            logger.error("Error during endpoint discovery: {}", e.getMessage());
            logger.debug("Exception details:", e);
            // Fallback to common endpoints on error
            discoveredEndpoints.addAll(getFallbackEndpoints());
        }

        return new ArrayList<>(discoveredEndpoints);
    }

    /**
     * Reads endpoints from the specification the user named: a URL or a local file. A URL goes through the HTTP client, so the scan's credentials are only sent to the
     * target (or a {@code scopeHosts} entry). Returns an empty list, with a warning saying why, when
     * nothing usable can be read.
     */
    private List<EndpointInfo> discoverFromConfiguredSpec(String reference) {
        String text;
        try {
            if (reference.startsWith("http://") || reference.startsWith("https://")) {
                text = fetchSpec(reference);
            } else {
                Path file = Path.of(reference);
                if (Files.isRegularFile(file)) {
                    text = Files.readString(file, StandardCharsets.UTF_8);
                } else {
                    logger.warn("The specification file {} does not exist.", reference);
                    return new ArrayList<>();
                }
            }
        } catch (Exception e) {
            logger.warn("Could not read the specification {}: {}", reference, e.getMessage());
            return new ArrayList<>();
        }
        if (text == null || text.isBlank()) {
            return new ArrayList<>();
        }

        String json = specToJson(text);
        if (json == null) {
            logger.warn("{} is not an OpenAPI or Swagger document (expected JSON or YAML with a top-level " +
                    "\"openapi\" or \"swagger\" key).", reference);
            return new ArrayList<>();
        }
        List<EndpointInfo> endpoints = parseOpenApiSpec(json);
        if (endpoints.isEmpty()) {
            logger.warn("The specification {} lists no endpoints.", reference);
        }
        return endpoints;
    }

    private String fetchSpec(String url) throws IOException {
        HttpResponse response = httpClient.getWithStatus(url, Map.of());
        if (response == null || !response.isSuccess() || response.getBody() == null) {
            logger.warn("Could not fetch the specification {} (HTTP {}).", url,
                    response == null ? "no response" : String.valueOf(response.getStatusCode()));
            return null;
        }
        return response.getBody();
    }

    /** Returns the specification as JSON text, converting YAML, or null if it is not a specification. */
    private String specToJson(String text) {
        try {
            String trimmed = text.trim();
            JsonNode root = trimmed.startsWith("{")
                    ? objectMapper.readTree(trimmed)
                    : new ObjectMapper(new YAMLFactory()).readTree(trimmed);
            if (root == null || !root.isObject() || !(root.has("openapi") || root.has("swagger"))) {
                return null;
            }
            return objectMapper.writeValueAsString(root);
        } catch (Exception e) {
            logger.debug("Specification is neither JSON nor YAML: {}", e.getMessage());
            return null;
        }
    }

    /**
     * Attempts to discover endpoints by finding and parsing OpenAPI/Swagger specifications.
     *
     * @return List of endpoints discovered from specifications
     */
    private List<EndpointInfo> discoverFromSpecifications() {
        List<EndpointInfo> endpoints = new ArrayList<>();

        for (String specPath : SPEC_PATHS) {
            try {
                String url = config.getTargetUrl() + specPath;
                logger.debug("Checking for API specification at: {}", url);

                // Must check the status code, not just body non-emptiness: a 404 error page
                // (which most servers return with a non-empty body) would otherwise be
                // mistaken for "found something here".
                HttpResponse httpResponse = httpClient.getWithStatus(url, Map.of());
                String response = httpResponse != null ? httpResponse.getBody() : null;

                if (httpResponse != null && httpResponse.isSuccess() && response != null && !response.isEmpty()) {
                    logger.info("Found potential API specification at: {}", url);

                    // Check if it's a valid JSON response that might be an OpenAPI spec
                    if (isValidJson(response) && (response.contains("\"swagger\"") ||
                            response.contains("\"openapi\""))) {

                        // Parse the specification and extract endpoints
                        endpoints.addAll(parseOpenApiSpec(response));

                        if (!endpoints.isEmpty()) {
                            return endpoints;
                        }
                    } else if (response.contains("<html") && response.contains("swagger")) {
                        // This might be Swagger UI - try to extract the spec URL
                        String specUrl = extractSpecUrlFromSwaggerUi(response);
                        if (specUrl != null) {
                            String baseUrl = extractBaseUrl(url);
                            String fullSpecUrl = specUrl.startsWith("http") ? specUrl : baseUrl + specUrl;

                            logger.debug("Extracted spec URL from Swagger UI: {}", fullSpecUrl);
                            String specResponse = httpClient.get(fullSpecUrl, Map.of());

                            if (specResponse != null && !specResponse.isEmpty() && isValidJson(specResponse)) {
                                endpoints.addAll(parseOpenApiSpec(specResponse));

                                if (!endpoints.isEmpty()) {
                                    return endpoints;
                                }
                            }
                        }
                    }
                }
            } catch (Exception e) {
                logger.debug("Error checking spec path {}: {}", specPath, e.getMessage());
                // Continue with next path
            }
        }

        return endpoints;
    }

    /**
     * Parses an OpenAPI/Swagger specification to extract endpoints.
     *
     * @param specJson The specification JSON string
     * @return List of endpoints extracted from the specification
     */
    private List<EndpointInfo> parseOpenApiSpec(String specJson) {
        List<EndpointInfo> endpoints = new ArrayList<>();

        try {
            JsonNode root = objectMapper.readTree(specJson);

            String basePath = specBasePath(root);

            // Determine if this is Swagger 2.0 or OpenAPI 3.x
            boolean isSwagger2 = root.has("swagger") && root.get("swagger").asText().startsWith("2");

            if (isSwagger2) {
                // Parse Swagger 2.0
                JsonNode paths = root.path("paths");
                if (paths.isObject()) {
                    paths.properties().forEach(entry -> {
                        String path = basePath + entry.getKey();
                        JsonNode pathItem = entry.getValue();

                        pathItem.properties().forEach(methodEntry -> {
                            String method = methodEntry.getKey().toUpperCase();
                            // Skip non-HTTP method fields
                            if (Arrays.asList("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
                                    .contains(method)) {

                                EndpointInfo endpoint = new EndpointInfo(path, method);
                                endpoints.add(endpoint);
                            }
                        });
                    });
                }
            } else {
                // Parse OpenAPI 3.x
                JsonNode paths = root.path("paths");
                if (paths.isObject()) {
                    paths.properties().forEach(entry -> {
                        String path = basePath + entry.getKey();
                        JsonNode pathItem = entry.getValue();

                        pathItem.properties().forEach(methodEntry -> {
                            String method = methodEntry.getKey().toUpperCase();
                            // Skip non-HTTP method fields
                            if (Arrays.asList("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
                                    .contains(method)) {

                                boolean requiresAuth = resolveEffectiveSecurity(root, methodEntry.getValue());

                                EndpointInfo endpoint = new EndpointInfo(
                                        path, method, "application/json", null, requiresAuth);
                                endpoints.add(endpoint);
                            }
                        });
                    });
                }
            }

            logger.info("Extracted {} endpoints from OpenAPI specification", endpoints.size());

        } catch (Exception e) {
            logger.error("Error parsing OpenAPI specification: {}", e.getMessage());
        }

        return endpoints;
    }

    /**
     * The path that the specification puts in front of every route: {@code basePath} in Swagger 2.0,
     * the first {@code servers} entry in OpenAPI 3.x. Without it every request misses the API and
     * gets a 404. Empty when the target URL already has a path, because the user then chose the
     * base, or when the specification describes another host, whose layout may differ.
     */
    private String specBasePath(JsonNode root) {
        URI target;
        URI server;
        try {
            target = new URI(config.getTargetUrl());
            if (root.has("swagger")) {
                String host = root.path("host").asText("");
                String path = root.path("basePath").asText("");
                server = new URI(host.isEmpty() ? path : target.getScheme() + "://" + host + path);
            } else {
                JsonNode first = root.path("servers").path(0);
                String url = first.path("url").asText("");
                for (Map.Entry<String, JsonNode> variable : first.path("variables").properties()) {
                    url = url.replace("{" + variable.getKey() + "}", variable.getValue().path("default").asText(""));
                }
                server = new URI(url);
            }
        } catch (URISyntaxException e) {
            logger.warn("Ignoring the specification's server URL: {}", e.getMessage());
            return "";
        }

        String basePath = server.getRawPath() == null ? "" : server.getRawPath().replaceAll("/+$", "");
        String targetPath = target.getRawPath() == null ? "" : target.getRawPath();
        if (!basePath.startsWith("/") || !targetPath.replace("/", "").isEmpty()) {
            return "";
        }
        if (server.getHost() != null
                && !(server.getHost().equalsIgnoreCase(target.getHost()) && port(server) == port(target))) {
            logger.warn("The specification is for {}, not the target, so its base path {} is not used. If the " +
                    "target serves the API there too, add it to the target URL.", server.getHost(), basePath);
            return "";
        }
        logger.info("Using the specification's base path {}", basePath);
        return basePath;
    }

    private static int port(URI uri) {
        return uri.getPort() != -1 ? uri.getPort() : "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    /**
     * Resolves whether an OpenAPI 3.x operation requires authentication, following the
     * specification's inheritance rules rather than looking at the operation alone (which made
     * every operation of a spec with only root-level security look public, so the auth checks
     * that only run on protected endpoints skipped all of them).
     *
     * <ol>
     *   <li>The operation's own {@code security}, when present: a non-empty array requires auth,
     *       an explicit empty array {@code []} marks it public.</li>
     *   <li>Otherwise the root {@code security}, with the same meaning.</li>
     *   <li>Otherwise it is public. Defining {@code components.securitySchemes} does not by itself
     *       require anything: a scheme only applies where a {@code security} requirement names it,
     *       so an operation that declares none is public (VAmPI marks only its protected
     *       operations, and treating the rest as protected reported them as missing
     *       authentication).</li>
     * </ol>
     */
    static boolean resolveEffectiveSecurity(JsonNode root, JsonNode operation) {
        JsonNode opSecurity = operation == null ? null : operation.get("security");
        if (opSecurity != null && opSecurity.isArray()) {
            return opSecurity.size() > 0;
        }
        JsonNode rootSecurity = root == null ? null : root.get("security");
        if (rootSecurity != null && rootSecurity.isArray()) {
            return rootSecurity.size() > 0;
        }
        return false;
    }

    /**
     * Extracts the specification URL from Swagger UI HTML.
     *
     * @param html The Swagger UI HTML
     * @return The specification URL or null if not found
     */
    private String extractSpecUrlFromSwaggerUi(String html) {
        // Look for the spec URL in the Swagger UI HTML
        Pattern pattern = Pattern.compile("url:\\s*['\"]([^'\"]+)['\"]");
        Matcher matcher = pattern.matcher(html);

        if (matcher.find()) {
            return matcher.group(1);
        }

        return null;
    }

    /**
     * Extracts the base URL from a full URL.
     *
     * @param url The full URL
     * @return The base URL
     */
    private String extractBaseUrl(String url) {
        int pathStart = url.indexOf("/", 8); // Skip "http://" or "https://"
        if (pathStart != -1) {
            return url.substring(0, pathStart);
        }
        return url;
    }

    /**
     * Requests the guessed paths concurrently, at most {@code --threads} at a time: one by one, the
     * 160 guesses take 160 round trips before the scan starts. A path whose request failed is absent.
     */
    private Map<String, HttpResponse> fetchAll(List<String> paths) {
        Map<String, HttpResponse> responses = new ConcurrentHashMap<>();
        Semaphore limiter = new Semaphore(Math.max(1, config.getThreads()));
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            for (String path : paths) {
                executor.execute(() -> {
                    limiter.acquireUninterruptibly();
                    // The attribution is per thread, so the caller's does not reach this one
                    try (EvidenceLog.Attribution ignored = EvidenceLog.attribute("discovery", null)) {
                        HttpResponse response = httpClient.getWithStatus(config.getTargetUrl() + path, Map.of());
                        if (response != null) {
                            responses.put(path, response);
                        }
                    } catch (Exception e) {
                        logger.debug("Error testing path {}: {}", path, e.getMessage());
                    } finally {
                        limiter.release();
                    }
                });
            }
        }
        return responses;
    }

    /**
     * Explores common API root paths to find valid API endpoints.
     *
     * @return List of endpoints discovered from root paths
     */
    private List<EndpointInfo> exploreApiRoots() {
        List<EndpointInfo> endpoints = new ArrayList<>();

        Map<String, HttpResponse> responses = fetchAll(COMMON_API_ROOTS);
        for (String rootPath : COMMON_API_ROOTS) {
            try {
                String url = config.getTargetUrl() + rootPath;

                // Gate on the status code, not just a non-empty body: a 404/error page has a
                // body too, and would otherwise make every generic guess look like a hit.
                HttpResponse httpResponse = responses.get(rootPath);
                String response = httpResponse != null ? httpResponse.getBody() : null;

                if (httpResponse != null && httpResponse.isSuccess() && response != null && !response.isEmpty()
                        && !isGenericUnknownPathResponse(httpResponse)) {
                    logger.info("Found potential API root at: {}", url);

                    // If we get a valid response, add the root path
                    endpoints.add(new EndpointInfo(rootPath, "GET"));

                    // If it's JSON, it might be an API that returns available endpoints
                    if (isValidJson(response)) {
                        try {
                            // Try to extract endpoints from the response
                            JsonNode root = objectMapper.readTree(response);
                            if (root.isArray() || (root.isObject() && root.size() > 0)) {
                                // This might be a listing of resources or endpoints
                                logger.debug("Root path returned JSON data, might contain API information");

                                // Add some child resource paths to test based on common patterns
                                for (String resource : COMMON_RESOURCES) {
                                    endpoints.add(new EndpointInfo(rootPath + "/" + resource, "GET"));
                                }
                            }
                        } catch (Exception e) {
                            logger.debug("Error parsing root path response: {}", e.getMessage());
                        }
                    }
                }
            } catch (Exception e) {
                logger.debug("Error testing root path {}: {}", rootPath, e.getMessage());
                // Continue with next path
            }
        }

        return endpoints;
    }

    /**
     * Tests common API resource patterns to find valid endpoints.
     *
     * @return List of endpoints discovered from common patterns
     */
    private List<EndpointInfo> testCommonResourcePatterns() {
        List<EndpointInfo> endpoints = new ArrayList<>();

        // Combine API roots with common resources
        Map<String, HttpResponse> responses = fetchAll(COMMON_API_ROOTS.stream()
                .flatMap(root -> COMMON_RESOURCES.stream().map(resource -> root + "/" + resource))
                .toList());
        for (String rootPath : COMMON_API_ROOTS) {
            for (String resource : COMMON_RESOURCES) {
                String resourcePath = rootPath + "/" + resource;

                try {
                    String url = config.getTargetUrl() + resourcePath;

                    // Gate on the status code rather than sniffing the body for the words
                    // "error"/"not found"/"404" — those substring checks both miss real 404
                    // pages that don't happen to say those exact words, and can reject a
                    // legitimate 200 response whose JSON payload happens to contain them
                    // (e.g. a field literally named "error").
                    HttpResponse httpResponse = responses.get(resourcePath);
                    String response = httpResponse != null ? httpResponse.getBody() : null;

                    if (httpResponse != null && httpResponse.isSuccess() && response != null && !response.isEmpty()
                            && !isGenericUnknownPathResponse(httpResponse)) {
                        logger.info("Found potential resource endpoint: {}", url);

                        // Add the base resource endpoint
                        endpoints.add(new EndpointInfo(resourcePath, "GET"));

                        // Add the resource with ID parameter for common methods
                        for (String method : COMMON_METHODS) {
                            endpoints.add(new EndpointInfo(resourcePath + "/{id}", method));
                        }

                        // If we found users, add some common user-related endpoints
                        if (resource.equals("users") || resource.equals("accounts")) {
                            endpoints.add(new EndpointInfo(resourcePath + "/me", "GET"));
                            endpoints.add(new EndpointInfo(resourcePath + "/{id}/profile", "GET"));
                        }

                        // If we found products, add some common product-related endpoints
                        if (resource.equals("products") || resource.equals("items")) {
                            endpoints.add(new EndpointInfo(resourcePath + "/search", "GET"));
                            endpoints.add(new EndpointInfo(resourcePath + "/categories", "GET"));
                        }
                    }
                } catch (Exception e) {
                    logger.debug("Error testing resource path {}: {}", resourcePath, e.getMessage());
                    // Continue with next path
                }
            }
        }

        return endpoints;
    }

    /**
     * Reports whether a 2xx response to a guessed path is just what this target returns for any
     * path that doesn't exist.
     *
     * <p>Gating on the status code alone (the previous behaviour) is correct for a target that
     * answers 404 for unknown paths, and this method leaves that case untouched. It only has an
     * effect on a target that answers 2xx for unknown paths, where a status-code check cannot
     * tell a real endpoint from the catch-all and every guess below would otherwise be recorded
     * as a discovery.</p>
     *
     * @param response the response to a guessed path
     * @return true when the response is indistinguishable from the target's unknown-path answer
     */
    private boolean isGenericUnknownPathResponse(HttpResponse response) {
        return softNotFoundDetector.looksLikeUnknownPath(config.getTargetUrl(), httpClient, response);
    }

    /**
     * Gets a list of common fallback endpoints to use when discovery fails.
     *
     * @return List of common API endpoints
     */
    private List<EndpointInfo> getFallbackEndpoints() {
        List<EndpointInfo> endpoints = new ArrayList<>();

        // Default base path
        String basePath = "/api/v1";

        // Add common endpoints for testing
        endpoints.add(new EndpointInfo(basePath + "/users", "GET"));
        endpoints.add(new EndpointInfo(basePath + "/users/{id}", "GET"));
        endpoints.add(new EndpointInfo(basePath + "/users", "POST"));
        endpoints.add(new EndpointInfo(basePath + "/users/{id}", "PUT"));
        endpoints.add(new EndpointInfo(basePath + "/users/{id}", "DELETE"));

        endpoints.add(new EndpointInfo(basePath + "/auth/login", "POST"));
        endpoints.add(new EndpointInfo(basePath + "/auth/logout", "POST"));

        endpoints.add(new EndpointInfo(basePath + "/products", "GET"));
        endpoints.add(new EndpointInfo(basePath + "/products/{id}", "GET"));

        endpoints.add(new EndpointInfo(basePath + "/orders", "GET"));
        endpoints.add(new EndpointInfo(basePath + "/orders/{id}", "GET"));
        endpoints.add(new EndpointInfo(basePath + "/orders", "POST"));

        logger.info("Using {} fallback endpoints for testing", endpoints.size());
        return endpoints;
    }

    /**
     * Checks if a string is valid JSON.
     *
     * @param json The string to check
     * @return true if the string is valid JSON
     */
    private boolean isValidJson(String json) {
        try {
            objectMapper.readTree(json);
            return true;
        } catch (IOException e) {
            return false;
        }
    }
}