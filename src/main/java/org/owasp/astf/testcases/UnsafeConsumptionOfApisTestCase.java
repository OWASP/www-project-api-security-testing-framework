package org.owasp.astf.testcases;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.EndpointInfo;
import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.http.HttpResponse;
import org.owasp.astf.core.result.EvidenceMasking;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.Severity;

/**
 * Tests for API10:2023 Unsafe Consumption of APIs.
 *
 * Developers tend to trust data received from third-party APIs more than user input.
 * APIs that pass third-party data through without validation, or that redirect to
 * untrusted third-party URLs, can be exploited as vectors for injection attacks.
 *
 * @see <a href="https://owasp.org/API-Security/editions/2023/en/0xaa-unsafe-consumption-of-apis/">OWASP API10:2023</a>
 */
public class UnsafeConsumptionOfApisTestCase implements TestCase {
    private static final Logger logger = LogManager.getLogger(UnsafeConsumptionOfApisTestCase.class);

    // Patterns suggesting the API integrates with or proxies third-party services
    private static final List<String> INTEGRATION_PATH_PATTERNS = List.of(
            "webhook", "proxy", "integration", "external", "third-party", "thirdparty",
            "import", "export", "sync", "feed", "aggregate", "forward", "relay",
            "partner", "vendor", "provider", "service"
    );

    // Injection payloads to test if third-party data is validated
    private static final List<String> INJECTION_PAYLOADS = List.of(
            "<script>alert('xss')</script>",
            "'; DROP TABLE users; --",
            "../../../etc/passwd",      // Path traversal
            "%00null",                  // Null byte injection
            "\\x00",                    // Null byte (hex)
            "admin'/*",                 // SQL comment injection
            "\r\nX-Injected-Header: value" // HTTP header injection
    );

    // Patterns that indicate successful injection in a 2xx response
    private static final List<String> INJECTION_SUCCESS_PATTERNS = List.of(
            "<script>",               // Unescaped XSS
            "alert('xss')",           // XSS executed context
            "root:x:0:0",            // /etc/passwd content
            "X-Injected-Header"      // Header injection reflected
    );
    // Unique arithmetic marker (1337*1337). "49" from 7*7 was both too common and
    // explicitly skipped by the success-pattern loop, so SSTI could never fire.
    private static final String SSTI_RESULT_MARKER = "1787569";

    private static final List<SstiProbe> SSTI_PROBES = List.of(
            new SstiProbe("{{1337*1337}}", "Jinja2/Twig/Nunjucks"),
            new SstiProbe("${1337*1337}", "Spring EL/JSP EL/FreeMarker"),
            new SstiProbe("<%= 1337*1337 %>", "ERB/EJS"),
            new SstiProbe("#{1337*1337}", "Ruby string interp/Thymeleaf legacy/Pug"),
            new SstiProbe("*{1337*1337}", "Thymeleaf selection"),
            new SstiProbe("[[${1337*1337}]]", "Thymeleaf inline"),
            new SstiProbe("@(1337*1337)", "Razor")
    );

    private record SstiProbe(String payload, String engineFamily) {}

    // SQL-error patterns are checked separately against error (5xx) responses — real
    // error-based SQL injection almost always manifests as a 500 with the DB error text,
    // not a 2xx, so gating these behind isSuccess() would make the most common signal
    // unreachable.
    private static final List<String> SQL_ERROR_PATTERNS = List.of(
            "sql syntax", "syntax error", "mysql", "sqlite", "postgresql", "ora-0", "sqlstate"
    );

    // Bare "/callback/" and "/hooks/" alone are not enough: public "call me back" forms would
    // false-positive. Receivers must name a webhook segment or a known provider (#198).

    private static final List<String> WEBHOOK_PROVIDERS = List.of("stripe", "github", "slack");

    private static final String ZERO_SIGNATURE = "0".repeat(64);
    private static final long STALE_TIMESTAMP_AGE_SECONDS = 3600;
    private static final ObjectMapper JSON = new ObjectMapper();

    private static final String STRIPE_BODY =
            "{\"id\":\"evt_astf_test\",\"type\":\"ping\",\"data\":{\"object\":{}}}";
    private static final String GITHUB_BODY = "{\"zen\":\"astf-ping\",\"hook_id\":1}";
    private static final String SLACK_BODY = "{\"type\":\"url_verification\",\"challenge\":\"astf\"}";

    // Words that show the server rejected the request even though it answered 2xx.
    private static final List<String> WEBHOOK_REJECTION_MARKERS = List.of(
            "signature", "unauthorized", "forbidden", "denied"
    );

    @Override
    public String getId() {
        return "ASTF-API10-2023";
    }

    @Override
    public String getName() {
        return "Unsafe Consumption of APIs";
    }

    @Override
    public String getDescription() {
        return "Tests for insufficient validation of data consumed from third-party APIs, " +
               "including injection vulnerabilities and unsafe redirect behaviors in API integrations.";
    }

    @Override
    public List<Finding> execute(EndpointInfo endpoint, HttpClient httpClient) throws IOException {
        logger.info("Executing {} test on {}", getId(), endpoint);
        List<Finding> findings = new ArrayList<>();

        findings.addAll(testInjectionViaIntegrationEndpoints(endpoint, httpClient));
        findings.addAll(testServerSideTemplateInjection(endpoint, httpClient));
        findings.addAll(testOpenRedirect(endpoint, httpClient));
        findings.addAll(checkTlsForExternalCalls(endpoint, httpClient));
        findings.addAll(checkWebhookSignatureVerification(endpoint, httpClient));

        return findings;
    }

    private List<Finding> testInjectionViaIntegrationEndpoints(EndpointInfo endpoint, HttpClient httpClient) {
        List<Finding> findings = new ArrayList<>();

        if (!isIntegrationEndpoint(endpoint)) {
            return findings;
        }

        String method = endpoint.getMethod().toUpperCase(Locale.ROOT);

        for (String payload : INJECTION_PAYLOADS) {
            try {
                HttpResponse response = sendIntegrationPayload(endpoint, httpClient, method, payload);

                if (response != null && response.isSuccess()) {
                    String responseBody = response.getBody();
                    for (String pattern : INJECTION_SUCCESS_PATTERNS) {
                        if (responseBody.toLowerCase().contains(pattern.toLowerCase())) {
                            Finding finding = new Finding(
                                    UUID.randomUUID().toString(),
                                    "Injection Vulnerability in API Integration Endpoint",
                                    String.format("The API integration endpoint at '%s' appears to reflect " +
                                            "unvalidated input back in the response. This may indicate " +
                                            "that data from third-party API calls is not properly validated " +
                                            "before being used or returned. Detected pattern: '%s'.",
                                            endpoint.getPath(), pattern),
                                    Severity.HIGH,
                                    getId(),
                                    endpoint.getMethod() + " " + endpoint.getPath(),
                                    "Treat all data from third-party APIs as untrusted user input. " +
                                    "Validate and sanitize all externally-sourced data before using it. " +
                                    "Implement output encoding appropriate to the context. " +
                                    "Use parameterized queries for any database operations using external data."
                            );
                            finding.setEvidence("Payload: " + payload + "\nPattern found: " + pattern);
                            findings.add(finding);
                            return findings; // One injection finding is enough
                        }
                    }
                } else if (response != null && response.isServerError()) {
                    // Error-based SQL injection almost always surfaces as a 5xx with the raw
                    // database error text, not a 2xx — check separately from the success path.
                    String responseBody = response.getBody().toLowerCase();
                    for (String pattern : SQL_ERROR_PATTERNS) {
                        if (responseBody.contains(pattern)) {
                            Finding finding = new Finding(
                                    UUID.randomUUID().toString(),
                                    "SQL Injection in API Integration Endpoint",
                                    String.format("The API integration endpoint at '%s' returned a database " +
                                            "error containing '%s' after receiving an injection payload, " +
                                            "indicating the input was passed unsanitized into a database query.",
                                            endpoint.getPath(), pattern),
                                    Severity.CRITICAL,
                                    getId(),
                                    endpoint.getMethod() + " " + endpoint.getPath(),
                                    "Use parameterized queries or prepared statements for all database " +
                                    "operations. Never concatenate untrusted input into SQL strings. " +
                                    "Return generic error messages to clients; log details server-side only."
                            );
                            finding.setEvidence("Payload: " + payload + "\nHTTP " + response.getStatusCode() +
                                    " with pattern found: " + pattern);
                            findings.add(finding);
                            return findings;
                        }
                    }
                }
            } catch (Exception e) {
                logger.debug("Error testing injection on {}: {}", endpoint, e.getMessage());
            }
        }

        return findings;
    }

    /**
     * Probes integration endpoints for server-side template injection using a unique
     * arithmetic marker ({@code 1337*1337=1787569}) that cannot occur naturally like {@code 49}.
     * One request per template syntax; reports HIGH (same as other confirmed injection findings)
     * only when the evaluated marker appears, was absent from the baseline, and is not a pure echo.
     */
    private List<Finding> testServerSideTemplateInjection(EndpointInfo endpoint, HttpClient httpClient) {
        List<Finding> findings = new ArrayList<>();
        if (!isIntegrationEndpoint(endpoint)) {
            return findings;
        }

        String method = endpoint.getMethod().toUpperCase(Locale.ROOT);
        String baselineBody = "";
        try {
            HttpResponse baseline = sendIntegrationPayload(endpoint, httpClient, method, "ssti-baseline");
            if (baseline != null) {
                baselineBody = baseline.getBody();
            }
        } catch (Exception e) {
            logger.debug("Error fetching SSTI baseline for {}: {}", endpoint, e.getMessage());
        }

        for (SstiProbe probe : SSTI_PROBES) {
            try {
                HttpResponse response = sendIntegrationPayload(endpoint, httpClient, method, probe.payload());
                if (response == null || !response.isSuccess()) {
                    continue;
                }
                String responseBody = response.getBody();
                if (isSstiEvaluation(responseBody, baselineBody)) {
                    Finding finding = new Finding(
                            UUID.randomUUID().toString(),
                            "Server-Side Template Injection in API Integration Endpoint",
                            String.format("The API integration endpoint at '%s' evaluated a template " +
                                    "expression and returned the unique marker '%s', indicating " +
                                    "server-side template injection (engine family: %s).",
                                    endpoint.getPath(), SSTI_RESULT_MARKER, probe.engineFamily()),
                            Severity.HIGH,
                            getId(),
                            endpoint.getMethod() + " " + endpoint.getPath(),
                            "Never pass untrusted input into a template engine. " +
                            "Disable expression evaluation for user-controlled strings, " +
                            "or render with a sandboxed/logic-less template engine. " +
                            "Treat third-party API data as untrusted input."
                    );
                    finding.setEvidence("Payload: " + probe.payload() +
                            "\nEngine family: " + probe.engineFamily() +
                            "\nEvaluated marker found: " + SSTI_RESULT_MARKER);
                    findings.add(finding);
                    return findings;
                }
            } catch (Exception e) {
                logger.debug("Error testing SSTI on {}: {}", endpoint, e.getMessage());
            }
        }

        return findings;
    }

    /**
     * True when the response contains the evaluated marker and the baseline did not.
     * A pure echo of the expression/payload (without {@code 1787569}) does not match.
     * A response may contain both the expression and the evaluated result — that still counts.
     */
    private boolean isSstiEvaluation(String responseBody, String baselineBody) {
        if (responseBody == null || !responseBody.contains(SSTI_RESULT_MARKER)) {
            return false;
        }
        return baselineBody == null || !baselineBody.contains(SSTI_RESULT_MARKER);
    }

    private HttpResponse sendIntegrationPayload(EndpointInfo endpoint, HttpClient httpClient,
                                                String method, String payload) throws IOException {
        if (method.equals("GET")) {
            String testUrl = endpoint.getFullUrl()
                    + (endpoint.getFullUrl().contains("?") ? "&" : "?") + "data=" + urlEncode(payload)
                    + "&query=" + urlEncode(payload);
            return httpClient.getWithStatus(testUrl, Map.of());
        }
        String body = String.format(
                "{\"data\":\"%s\",\"value\":\"%s\",\"query\":\"%s\"}",
                escapeJson(payload), escapeJson(payload), escapeJson(payload));
        return switch (method) {
            case "POST"  -> httpClient.postWithStatus(endpoint.getFullUrl(), Map.of(), "application/json", body);
            case "PUT"   -> httpClient.putWithStatus(endpoint.getFullUrl(), Map.of(), "application/json", body);
            case "PATCH" -> httpClient.patchWithStatus(endpoint.getFullUrl(), Map.of(), "application/json", body);
            default      -> null;
        };
    }

    private List<Finding> testOpenRedirect(EndpointInfo endpoint, HttpClient httpClient) {
        List<Finding> findings = new ArrayList<>();

        List<String> redirectParams = List.of("redirect", "return", "returnUrl", "return_url",
                "next", "continue", "url", "goto", "back");
        String maliciousUrl = "https://evil-attacker.example.com/phishing";
        String maliciousHost = "evil-attacker.example.com";

        if (!endpoint.getMethod().equalsIgnoreCase("GET")) {
            return findings;
        }

        for (String param : redirectParams) {
            String testUrl = endpoint.getFullUrl()
                    + (endpoint.getFullUrl().contains("?") ? "&" : "?")
                    + param + "=" + urlEncode(maliciousUrl);

            try {
                // Must not follow redirects: the default client consumes the 302 and only
                // returns the final response, so isRedirect() would never see the open redirect.
                HttpResponse response = httpClient.getWithStatusNoRedirect(testUrl, Map.of());

                if (response != null && response.isRedirect()) {
                    String location = response.getHeader("Location");
                    if (isExternalOpenRedirect(location, maliciousHost, endpoint.getFullUrl())) {
                        Finding finding = new Finding(
                                UUID.randomUUID().toString(),
                                "Open Redirect Vulnerability",
                                String.format("The endpoint redirects to an attacker-controlled URL when " +
                                        "the '%s' parameter is set to an external URL. This can be exploited " +
                                        "for phishing attacks by crafting trusted-looking URLs.", param),
                                Severity.MEDIUM,
                                getId(),
                                endpoint.getMethod() + " " + endpoint.getPath(),
                                "Validate redirect URLs against an allowlist of trusted domains. " +
                                "Reject or ignore redirect parameters pointing to external domains. " +
                                "Use relative paths for redirects where possible."
                        );
                        finding.setRequestDetails("GET " + testUrl);
                        finding.setEvidence("Location header: " + EvidenceMasking.maskLocation(location));
                        findings.add(finding);
                        break;
                    }
                }
            } catch (Exception e) {
                logger.debug("Error testing open redirect on {}: {}", endpoint, e.getMessage());
            }
        }

        return findings;
    }
    /**
     * True when {@code Location} sends the browser to the injected external host: an absolute URL,
     * or a scheme-relative one ({@code //host}, {@code /\host}, {@code \\host}) that browsers
     * resolve to another host. A path on the scanned host is not an open redirect.
     */
    private boolean isExternalOpenRedirect(String location, String maliciousHost, String endpointUrl) {
        if (location == null || location.isBlank()) {
            return false;
        }
        String normalized = location.trim();
        if (normalized.length() > 2 && (normalized.charAt(0) == '/' || normalized.charAt(0) == '\\')
                && (normalized.charAt(1) == '/' || normalized.charAt(1) == '\\')) {
            normalized = "https://" + normalized.substring(2).replace('\\', '/');
        }
        try {
            URI locationUri = URI.create(normalized);
            if (!locationUri.isAbsolute() || locationUri.getHost() == null) {
                return false;
            }
            String locationHost = locationUri.getHost().toLowerCase(Locale.ROOT);
            if (!locationHost.equals(maliciousHost.toLowerCase(Locale.ROOT))) {
                return false;
            }
            URI endpointUri = URI.create(endpointUrl);
            if (endpointUri.getHost() != null
                    && endpointUri.getHost().equalsIgnoreCase(locationUri.getHost())) {
                return false;
            }
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private List<Finding> checkTlsForExternalCalls(EndpointInfo endpoint, HttpClient httpClient) {
        List<Finding> findings = new ArrayList<>();

        if (!isIntegrationEndpoint(endpoint)) return findings;

        // Check if the API accepts HTTP (non-TLS) callback/webhook URLs
        List<String> httpCallbackParams = List.of("webhookUrl", "webhook_url", "callbackUrl", "callback_url");
        String httpPayload = "http://example.com/callback";

        if (!endpoint.getMethod().equals("POST") && !endpoint.getMethod().equals("PUT")) {
            return findings;
        }

        for (String param : httpCallbackParams) {
            String body = String.format("{\"%s\":\"%s\"}", param, httpPayload);
            try {
                HttpResponse response = endpoint.getMethod().equals("POST")
                        ? httpClient.postWithStatus(endpoint.getFullUrl(), Map.of(), "application/json", body)
                        : httpClient.putWithStatus(endpoint.getFullUrl(), Map.of(), "application/json", body);

                if (response != null && (response.isSuccess() || response.getStatusCode() == 201)) {
                    Finding finding = new Finding(
                            UUID.randomUUID().toString(),
                            "Insecure HTTP Webhook/Callback URL Accepted",
                            String.format("The API accepted an HTTP (non-TLS) webhook/callback URL via the " +
                                    "'%s' parameter. Webhooks over plain HTTP expose sensitive data to " +
                                    "network eavesdropping and man-in-the-middle attacks.", param),
                            Severity.MEDIUM,
                            getId(),
                            endpoint.getMethod() + " " + endpoint.getPath(),
                            "Require all webhook and callback URLs to use HTTPS. " +
                            "Validate that URLs use TLS before accepting them. " +
                            "Implement webhook signature verification to ensure payload integrity."
                    );
                    finding.setEvidence("HTTP webhook URL accepted: " + httpPayload);
                    findings.add(finding);
                    break;
                }
            } catch (Exception e) {
                logger.debug("Error testing TLS for external calls on {}: {}", endpoint, e.getMessage());
            }
        }

        return findings;
    }

    /**
     * Checks that an inbound webhook receiver verifies request signatures. Only benign event
     * bodies are sent (ping / url_verification shapes), with no signature, a wrong signature,
     * and a stale timestamp with a well-formed but invalid signature.
     */
    private List<Finding> checkWebhookSignatureVerification(EndpointInfo endpoint, HttpClient httpClient) {
        List<Finding> findings = new ArrayList<>();

        if (!isWebhookReceiverPath(endpoint)) {
            return findings;
        }
        String method = endpoint.getMethod().toUpperCase(Locale.ROOT);
        if (!method.equals("POST") && !method.equals("PUT") && !method.equals("PATCH")) {
            return findings;
        }

        String url = endpoint.getFullUrl();
        String path = endpoint.getPath().toLowerCase(Locale.ROOT);
        List<String> providers = WEBHOOK_PROVIDERS.stream().filter(path::contains).toList();
        if (providers.isEmpty()) {
            providers = WEBHOOK_PROVIDERS;
        }

        Finding unconfirmed = null;
        for (String provider : providers) {
            for (Map.Entry<String, Map<String, String>> variant : signatureVariants(provider).entrySet()) {
                try {
                    HttpResponse response = sendWebhookEvent(httpClient, method, url, variant.getValue(),
                            webhookBody(provider));
                    if (response == null || !response.isSuccess()) {
                        continue;
                    }
                    String responseBody = response.getBody();
                    String lower = responseBody.toLowerCase(Locale.ROOT);
                    if (WEBHOOK_REJECTION_MARKERS.stream().anyMatch(lower::contains)) {
                        continue;
                    }
                    String detail = provider + " event, " + variant.getKey();
                    if (webhookBodyShowsProcessing(responseBody)) {
                        Finding finding = new Finding(
                                UUID.randomUUID().toString(),
                                "Webhook Accepts Unsigned/Forged Events",
                                String.format("The webhook endpoint at '%s' returned HTTP %d and processed a " +
                                        "benign %s-style event sent with %s. Without signature verification " +
                                        "anyone can forge events, which may trigger state changes in the API.",
                                        endpoint.getPath(), response.getStatusCode(), provider,
                                        variant.getKey()),
                                Severity.CRITICAL,
                                getId(),
                                endpoint.getMethod() + " " + endpoint.getPath(),
                                webhookRemediation()
                        );
                        finding.setRequestDetails(method + " " + url + "\nHeaders: "
                                + describeHeaders(variant.getValue()));
                        finding.setEvidence("Variant: " + detail + "\nHTTP " + response.getStatusCode()
                                + "\nResponse: " + truncate(responseBody));
                        findings.add(finding);
                        return findings;
                    }
                    if (unconfirmed == null) {
                        unconfirmed = new Finding(
                                UUID.randomUUID().toString(),
                                "Webhook Signature Check Not Confirmed",
                                String.format("The webhook endpoint at '%s' returned HTTP %d with an empty or " +
                                        "generic body for a benign %s-style event sent with %s. It was not " +
                                        "rejected, so signature verification could not be confirmed.",
                                        endpoint.getPath(), response.getStatusCode(), provider,
                                        variant.getKey()),
                                Severity.MEDIUM,
                                getId(),
                                endpoint.getMethod() + " " + endpoint.getPath(),
                                webhookRemediation()
                        );
                        unconfirmed.setRequestDetails(method + " " + url + "\nHeaders: "
                                + describeHeaders(variant.getValue()));
                        unconfirmed.setEvidence("Variant: " + detail + "\nHTTP " + response.getStatusCode()
                                + "\nResponse: " + truncate(responseBody));
                    }
                } catch (Exception e) {
                    logger.debug("Error testing webhook signature on {}: {}", endpoint, e.getMessage());
                }
            }
        }

        if (unconfirmed != null) {
            findings.add(unconfirmed);
        }
        return findings;
    }

    private boolean isWebhookReceiverPath(EndpointInfo endpoint) {
        String path = endpoint.getPath().toLowerCase(Locale.ROOT);
        int q = path.indexOf('?');
        if (q >= 0) {
            path = path.substring(0, q);
        }
        boolean providerNamed = WEBHOOK_PROVIDERS.stream().anyMatch(path::contains);
        boolean webhookNamed = path.contains("webhook");
        // Require a webhook segment or a known provider name — not bare /callback/ or /hooks/.
        if (!providerNamed && !webhookNamed) {
            return false;
        }
        // Singular /webhook/... receiver (not the /webhooks collection).
        if (path.contains("/webhook/") && !path.contains("/webhooks/")) {
            return true;
        }
        if (path.endsWith("/webhook")) {
            return true;
        }
        // /webhooks/<provider-or-route>/... is a receiver; bare /webhooks is subscription management.
        int idx = path.indexOf("/webhooks/");
        if (idx >= 0) {
            String rest = path.substring(idx + "/webhooks/".length());
            if (!rest.isEmpty()) {
                return true;
            }
        }
        // Provider-named hook/callback routes (e.g. /hooks/github, /callback/stripe).
        if (providerNamed && (path.contains("/hooks/") || path.contains("/callback/")
                || path.contains("/callbacks/"))) {
            return true;
        }
        return false;
    }

    private Map<String, Map<String, String>> signatureVariants(String provider) {
        long now = System.currentTimeMillis() / 1000;
        long stale = now - STALE_TIMESTAMP_AGE_SECONDS;
        Map<String, Map<String, String>> variants = new LinkedHashMap<>();
        variants.put("no signature header", Map.of());
        switch (provider) {
            case "stripe" -> {
                variants.put("an invalid signature",
                        Map.of("Stripe-Signature", "t=" + now + ",v1=" + ZERO_SIGNATURE));
                variants.put("a stale timestamp",
                        Map.of("Stripe-Signature", "t=" + stale + ",v1=" + ZERO_SIGNATURE));
            }
            case "github" -> variants.put("an invalid signature",
                    Map.of("X-Hub-Signature-256", "sha256=" + ZERO_SIGNATURE));
            case "slack" -> {
                variants.put("an invalid signature", Map.of(
                        "X-Slack-Signature", "v0=" + ZERO_SIGNATURE,
                        "X-Slack-Request-Timestamp", String.valueOf(now)));
                variants.put("a stale timestamp", Map.of(
                        "X-Slack-Signature", "v0=" + ZERO_SIGNATURE,
                        "X-Slack-Request-Timestamp", String.valueOf(stale)));
            }
            default -> { }
        }
        return variants;
    }

    private String webhookBody(String provider) {
        return switch (provider) {
            case "stripe" -> STRIPE_BODY;
            case "github" -> GITHUB_BODY;
            default -> SLACK_BODY;
        };
    }

    private HttpResponse sendWebhookEvent(HttpClient httpClient, String method, String url,
                                          Map<String, String> headers, String body) throws IOException {
        // Real providers never send the scan's token. Use NoAuth so subscription endpoints behind
        // auth are not mistaken for receivers (and so forged signature headers are the only auth).
        return httpClient.sendWithStatusNoAuth(method, url, "application/json", body, headers);
    }

    private boolean webhookBodyShowsProcessing(String responseBody) {
        // CRITICAL only when the response echoes our benign event. Generic words like "received"
        // appear in ordinary acknowledgements and must not count (#198).
        if (responseBody == null || responseBody.isBlank()) {
            return false;
        }
        String lower = responseBody.toLowerCase(Locale.ROOT);
        if (lower.contains("evt_astf_test") || lower.contains("astf-ping")) {
            return true;
        }
        return lower.contains("challenge") && lower.contains("astf");
    }

    private String webhookRemediation() {
        return "Verify the provider's signature on every inbound webhook (Stripe-Signature, " +
                "X-Hub-Signature-256, X-Slack-Signature) using a constant-time comparison over the raw " +
                "request body, reject missing or invalid signatures with 400/401/403, and enforce a " +
                "timestamp tolerance (for example five minutes) to stop replayed events.";
    }

    private String describeHeaders(Map<String, String> headers) {
        return headers.isEmpty() ? "(no signature headers)" : headers.toString();
    }

    private String truncate(String value) {
        return value.length() <= 200 ? value : value.substring(0, 200) + "...";
    }

    private boolean isIntegrationEndpoint(EndpointInfo endpoint) {
        String path = endpoint.getPath().toLowerCase();
        return INTEGRATION_PATH_PATTERNS.stream().anyMatch(path::contains);
    }

    private String urlEncode(String value) {
        return value.replace(":", "%3A").replace("/", "%2F").replace("?", "%3F")
                .replace("=", "%3D").replace("&", "%26").replace(" ", "%20")
                .replace("<", "%3C").replace(">", "%3E").replace("'", "%27")
                .replace("\"", "%22").replace("\r", "%0D").replace("\n", "%0A")
                .replace("#", "%23"); // otherwise "#{...}" payloads are cut off as a URL fragment
    }

    private String escapeJson(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t");
    }
}
