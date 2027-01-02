package org.owasp.astf.testcases;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.EndpointInfo;
import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.http.HttpResponse;
import org.owasp.astf.core.http.SoftNotFoundDetector;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.Severity;

/**
 * Tests for API8:2023 Security Misconfiguration.
 *
 * Security misconfiguration covers a wide range of issues including missing security headers,
 * overly permissive CORS, exposed debug endpoints, unnecessary HTTP methods, and verbose error
 * messages that reveal sensitive implementation details.
 *
 * @see <a href="https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/">OWASP API8:2023</a>
 */
public class SecurityMisconfigurationTestCase implements TestCase {
    private static final Logger logger = LogManager.getLogger(SecurityMisconfigurationTestCase.class);
    // X-XSS-Protection is intentionally omitted: OWASP Secure Headers / cheat sheets mark it
    // deprecated (browser XSS auditor caused vulnerabilities). Presence of a non-zero value is
    // reported separately below; absence is correct.
    private static final List<String> REQUIRED_SECURITY_HEADERS = List.of(
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Strict-Transport-Security",
            "Content-Security-Policy"
    );

    // Endpoints that are conventionally, intentionally public (e.g. container orchestration
    // liveness/readiness probes) — exposure alone isn't a meaningful misconfiguration, so these
    // get a lower severity than genuine debug/dump endpoints unless they leak real content.
    private static final List<String> CONVENTIONALLY_PUBLIC_ENDPOINTS = List.of(
            "/info", "/health", "/status", "/ping",
            "/actuator/health", "/actuator/info"
    );

    private static final List<String> DEBUG_ENDPOINTS = List.of(
            "/actuator", "/actuator/health", "/actuator/env", "/actuator/beans",
            "/actuator/mappings", "/actuator/metrics", "/actuator/info",
            "/.env", "/debug", "/debug/vars", "/_debug",
            "/info", "/health", "/status", "/ping",
            "/swagger-ui.html", "/swagger-ui/", "/v2/api-docs", "/v3/api-docs",
            "/openapi.json", "/openapi.yaml", "/api-docs",
            "/console", "/h2-console", "/phpinfo.php",
            "/__debug__", "/server-status", "/server-info",
            "/trace", "/dump", "/heapdump", "/threaddump"
    );

    // Sensitive-value patterns require a colon/quote after the keyword, so a generic message
    // like "invalid API key" (no actual value disclosed) doesn't match — only an actual
    // key-value-shaped disclosure like "password": "..." or apiKey=... does.
    private static final List<String> ERROR_SENSITIVE_VALUE_PATTERNS = List.of(
            "password[\"']?\\s*[:=]", "secret[\"']?\\s*[:=]", "api[_-]?key[\"']?\\s*[:=]",
            "credential[\"']?\\s*[:=]", "private[_-]?key[\"']?\\s*[:=]"
    );

    private static final List<String> ERROR_SENSITIVE_PATTERNS = List.of(
            "stack trace", "stacktrace", "at org.", "at java.", "at com.",
            "exception", "NullPointerException", "SQLException",
            "org.springframework", "hibernate", "datasource",
            "internal server error at", "caused by:"
    );

    /**
     * Guards the debug-endpoint probing below against targets that answer 2xx for every unknown
     * path. Held per instance so the baseline probe runs once per target for the whole scan
     * rather than once per endpoint.
     */
    private final SoftNotFoundDetector softNotFoundDetector = new SoftNotFoundDetector();
    // Target-level debug probes run once per base URL per scan, not once per endpoint and not
    // only when "/" is in the endpoint list (grey-box --endpoints-file --no-discovery often
    // omits "/"). Keyed by HttpClient so a new scan starts fresh; ConcurrentHashMap.newKeySet
    // is safe under the scanner's concurrent virtual threads.
    private final Map<HttpClient, Set<String>> probedDebugBaseUrls =
            Collections.synchronizedMap(new WeakHashMap<>());

    @Override
    public String getId() {
        return "ASTF-API8-2023";
    }

    @Override
    public String getName() {
        return "Security Misconfiguration";
    }

    @Override
    public String getDescription() {
        return "Tests for missing security headers, overly permissive CORS policies, exposed debug " +
               "endpoints, verbose error messages, and other common security misconfigurations.";
    }

    @Override
    public List<Finding> execute(EndpointInfo endpoint, HttpClient httpClient) throws IOException {
        logger.info("Executing {} test on {}", getId(), endpoint);
        List<Finding> findings = new ArrayList<>();

        findings.addAll(testMissingSecurityHeaders(endpoint, httpClient));
        findings.addAll(testCorsMisconfiguration(endpoint, httpClient));
        findings.addAll(testDebugEndpoints(endpoint, httpClient));
        findings.addAll(testVerboseErrors(endpoint, httpClient));

        return findings;
    }

    private List<Finding> testMissingSecurityHeaders(EndpointInfo endpoint, HttpClient httpClient) {
        List<Finding> findings = new ArrayList<>();

        try {
            HttpResponse response = httpClient.getWithStatus(endpoint.getFullUrl(), Map.of());
            if (response == null || response.isNotFound()) return findings;

            List<String> missingHeaders = new ArrayList<>();
            for (String header : REQUIRED_SECURITY_HEADERS) {
                if (!response.hasHeader(header)) {
                    missingHeaders.add(header);
                }
            }

            if (!missingHeaders.isEmpty()) {
                Finding finding = new Finding(
                        UUID.randomUUID().toString(),
                        "Missing Security Response Headers",
                        "The API response is missing important security headers: " +
                        String.join(", ", missingHeaders) + ". These headers protect against " +
                        "common web vulnerabilities including clickjacking, MIME sniffing, and XSS.",
                        missingHeaders.size() >= 3 ? Severity.MEDIUM : Severity.LOW,
                        getId(),
                        endpoint.getMethod() + " " + endpoint.getPath(),
                        "Add the following security headers to all API responses: " +
                        "X-Content-Type-Options: nosniff, X-Frame-Options: DENY, " +
                        "Strict-Transport-Security: max-age=31536000; includeSubDomains, " +
                        "Content-Security-Policy: default-src 'self'. " +
                        "Do not send X-XSS-Protection (deprecated); omit it or set it to 0."
                );
                finding.setEvidence("Missing headers: " + String.join(", ", missingHeaders));
                findings.add(finding);
            }

            findings.addAll(checkDeprecatedXssProtection(endpoint, response));
            findings.addAll(checkAuthenticatedCacheControl(endpoint, httpClient, response));
        } catch (Exception e) {
            logger.debug("Error testing security headers on {}: {}", endpoint, e.getMessage());
        }

        return findings;
    }

    private List<Finding> checkDeprecatedXssProtection(EndpointInfo endpoint, HttpResponse response) {
        List<Finding> findings = new ArrayList<>();
        String xss = response.getHeader("X-XSS-Protection");
        if (xss == null) {
            return findings;
        }
        String trimmed = xss.trim();
        if (trimmed.equals("0")) {
            return findings;
        }
        Finding finding = new Finding(
                UUID.randomUUID().toString(),
                "Deprecated X-XSS-Protection Header Enabled",
                "The response sends X-XSS-Protection: " + xss + ". This header is deprecated: " +
                "browser XSS auditors that honoured it introduced vulnerabilities, and modern " +
                "browsers ignore or have removed the feature. OWASP recommends omitting the " +
                "header or setting it to 0.",
                Severity.LOW,
                getId(),
                endpoint.getMethod() + " " + endpoint.getPath(),
                "Remove the X-XSS-Protection header, or set it to 0. Prefer Content-Security-Policy " +
                "for XSS mitigation."
        );
        finding.setEvidence("X-XSS-Protection: " + xss);
        findings.add(finding);
        return findings;
    }

    private List<Finding> checkAuthenticatedCacheControl(EndpointInfo endpoint, HttpClient httpClient,
                                                          HttpResponse response) {
        List<Finding> findings = new ArrayList<>();
        if (!isAuthenticatedResponse(endpoint, httpClient, response)) {
            return findings;
        }
        if (cacheControlHasNoStore(response)) {
            return findings;
        }
        String cacheControl = response.getHeader("Cache-Control");
        Finding finding = new Finding(
                UUID.randomUUID().toString(),
                "Authenticated Response Missing Cache-Control: no-store",
                "An authenticated or session-bearing response does not include Cache-Control: " +
                "no-store" + (cacheControl != null ? " (got: " + cacheControl + ")" : "") +
                ". Cached copies of authenticated API responses can leak sensitive data via " +
                "shared caches or the browser back/forward cache. no-cache alone is not sufficient.",
                Severity.LOW,
                getId(),
                endpoint.getMethod() + " " + endpoint.getPath(),
                "Send Cache-Control: no-store (optionally with private) on authenticated responses."
        );
        finding.setEvidence(cacheControl != null
                ? "Cache-Control: " + cacheControl
                : "Cache-Control header absent");
        findings.add(finding);
        return findings;
    }

    private boolean isAuthenticatedResponse(EndpointInfo endpoint, HttpClient httpClient,
                                            HttpResponse response) {
        if (carriesSetCookie(response)) {
            return true;
        }
        String token = httpClient.getConfiguredBearerToken();
        boolean credentialsConfigured = token != null && !token.isEmpty();
        if (!credentialsConfigured || !response.isSuccess() || cacheControlHasNoStore(response)) {
            return false;
        }
        // A 2xx that carried the token is only "authenticated" if the same URL is refused without
        // it; otherwise public endpoints (health, docs, catalogues) would all be flagged.
        try {
            HttpResponse anonymous = httpClient.getWithStatusNoAuth(endpoint.getFullUrl());
            return anonymous != null && (anonymous.getStatusCode() == 401 || anonymous.getStatusCode() == 403);
        } catch (IOException e) {
            logger.debug("Anonymous control request failed for {}: {}", endpoint, e.getMessage());
            return false;
        }
    }

    private boolean carriesSetCookie(HttpResponse response) {
        return response.hasHeader("Set-Cookie");
    }

    private boolean cacheControlHasNoStore(HttpResponse response) {
        String cacheControl = response.getHeader("Cache-Control");
        if (cacheControl == null) {
            return false;
        }
        return cacheControl.toLowerCase(Locale.ROOT).contains("no-store");
    }

    private List<Finding> testCorsMisconfiguration(EndpointInfo endpoint, HttpClient httpClient) {
        List<Finding> findings = new ArrayList<>();

        try {
            // Send a request with a suspicious Origin header to test CORS policy
            Map<String, String> corsHeaders = Map.of(
                    "Origin", "https://evil-attacker.com",
                    "Access-Control-Request-Method", "GET"
            );

            HttpResponse response = httpClient.getWithStatus(endpoint.getFullUrl(), corsHeaders);
            if (response == null) return findings;

            String allowOrigin = response.getHeader("Access-Control-Allow-Origin");
            String allowCredentials = response.getHeader("Access-Control-Allow-Credentials");

            if ("*".equals(allowOrigin)) {
                findings.add(new Finding(
                        UUID.randomUUID().toString(),
                        "Wildcard CORS Policy",
                        "The API uses a wildcard (*) Access-Control-Allow-Origin policy, allowing any " +
                        "website to make cross-origin requests. This may expose sensitive data to " +
                        "malicious websites.",
                        Severity.MEDIUM,
                        getId(),
                        endpoint.getMethod() + " " + endpoint.getPath(),
                        "Restrict CORS to specific trusted origins. Never combine wildcard CORS with " +
                        "Access-Control-Allow-Credentials: true. Use an origin allowlist."
                ));
            } else if ("https://evil-attacker.com".equals(allowOrigin)) {
                // The server reflected back the attacker's origin
                String severity = "true".equalsIgnoreCase(allowCredentials) ? "CRITICAL" : "HIGH";
                findings.add(new Finding(
                        UUID.randomUUID().toString(),
                        "Overly Permissive CORS - Arbitrary Origin Reflected",
                        "The API reflects any provided Origin header in the Access-Control-Allow-Origin " +
                        "response header" + ("true".equalsIgnoreCase(allowCredentials)
                                ? " AND allows credentials, enabling session hijacking attacks" : "") + ".",
                        "true".equalsIgnoreCase(allowCredentials) ? Severity.CRITICAL : Severity.HIGH,
                        getId(),
                        endpoint.getMethod() + " " + endpoint.getPath(),
                        "Validate the Origin header against an allowlist of trusted origins. " +
                        "Never reflect arbitrary origins. Do not allow credentials with permissive CORS."
                ));
            } else {
                findings.addAll(testCorsOriginBypasses(endpoint, httpClient));
            }
        } catch (Exception e) {
            logger.debug("Error testing CORS on {}: {}", endpoint, e.getMessage());
        }

        return findings;
    }

    /**
     * Runs when the API does not reflect an arbitrary origin, so the policy is some kind of
     * allowlist. Tries the origins that common allowlist mistakes let through: the {@code null}
     * origin (sandboxed iframes, {@code file:} pages and some redirects send it), the target host
     * used as a prefix of an attacker domain (a {@code startsWith} check), and an attacker domain
     * ending in the target's registrable domain (an {@code endsWith} check without a dot). Only an
     * exact echo of the probed origin in {@code Access-Control-Allow-Origin} counts.
     */
    private List<Finding> testCorsOriginBypasses(EndpointInfo endpoint, HttpClient httpClient) {
        List<Finding> findings = new ArrayList<>();
        String host = corsTargetHost(endpoint);

        HttpResponse nullResponse = sendCorsProbe(endpoint, httpClient, "null");
        if (nullResponse != null && "null".equals(nullResponse.getHeader("Access-Control-Allow-Origin"))) {
            boolean credentials = "true".equalsIgnoreCase(nullResponse.getHeader("Access-Control-Allow-Credentials"));
            Finding finding = new Finding(
                    UUID.randomUUID().toString(),
                    "CORS Policy Trusts the null Origin",
                    "The API answers 'Origin: null' with 'Access-Control-Allow-Origin: null'" +
                    (credentials ? " and allows credentials" : "") + ". Any page can send a null " +
                    "origin from a sandboxed iframe, so this is equivalent to trusting every origin" +
                    (credentials ? " with the user's cookies." : "."),
                    credentials ? Severity.HIGH : Severity.LOW,
                    getId(),
                    endpoint.getMethod() + " " + endpoint.getPath(),
                    "Remove 'null' from the allowed origins. Never allow credentials for the null origin."
            );
            finding.setRequestDetails("GET " + endpoint.getFullUrl() + "\nOrigin: null");
            finding.setEvidence("Access-Control-Allow-Origin: null\nAccess-Control-Allow-Credentials: "
                    + nullResponse.getHeader("Access-Control-Allow-Credentials"));
            findings.add(finding);
        }

        if (host == null) {
            return findings;
        }
        List<String> accepted = new ArrayList<>();
        boolean anyCredentials = false;
        for (String origin : corsLookAlikeOrigins(host)) {
            HttpResponse response = sendCorsProbe(endpoint, httpClient, origin);
            if (response != null && origin.equals(response.getHeader("Access-Control-Allow-Origin"))) {
                accepted.add(origin);
                anyCredentials |= "true".equalsIgnoreCase(response.getHeader("Access-Control-Allow-Credentials"));
            }
        }
        if (!accepted.isEmpty()) {
            Finding finding = new Finding(
                    UUID.randomUUID().toString(),
                    "CORS Origin Allowlist Bypass",
                    String.format("The API does not reflect arbitrary origins, but it allows %s, which " +
                            "an attacker can register. The allowlist is matched by prefix or suffix " +
                            "instead of by exact origin%s.", String.join(" and ", accepted),
                            anyCredentials ? ", and credentials are allowed" : ""),
                    anyCredentials ? Severity.HIGH : Severity.MEDIUM,
                    getId(),
                    endpoint.getMethod() + " " + endpoint.getPath(),
                    "Compare the Origin header against a list of exact origins (scheme, host and port). " +
                    "Do not use startsWith, endsWith, contains or unanchored regular expressions."
            );
            finding.setRequestDetails("GET " + endpoint.getFullUrl() + "\nOrigin: " + String.join(" | ", accepted));
            finding.setEvidence("Allowed origins: " + String.join(", ", accepted)
                    + "\nAccess-Control-Allow-Credentials: " + anyCredentials);
            findings.add(finding);
        }
        return findings;
    }

    private HttpResponse sendCorsProbe(EndpointInfo endpoint, HttpClient httpClient, String origin) {
        try {
            return httpClient.getWithStatus(endpoint.getFullUrl(), Map.of(
                    "Origin", origin,
                    "Access-Control-Request-Method", "GET"
            ));
        } catch (Exception e) {
            logger.debug("Error sending CORS probe with origin {} to {}: {}", origin, endpoint, e.getMessage());
            return null;
        }
    }

    /** The target's host name, or null when the endpoint has no absolute URL. */
    static String corsTargetHost(EndpointInfo endpoint) {
        try {
            String host = java.net.URI.create(endpoint.getFullUrl()).getHost();
            return host == null || host.isEmpty() ? null : host.toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Look-alike origins for {@code host}: the host as a prefix of an attacker domain, and, when
     * the host is a domain name with at least two labels, an attacker domain that ends in its last
     * two labels. IP addresses and single-label hosts such as {@code localhost} only get the
     * prefix origin, since nobody can register a look-alike of them.
     */
    static List<String> corsLookAlikeOrigins(String host) {
        List<String> origins = new ArrayList<>();
        origins.add("https://" + host + ".evil-attacker.com");
        boolean ipAddress = host.matches("[0-9.]+") || host.contains(":");
        String[] labels = host.split("\\.");
        if (!ipAddress && labels.length >= 2) {
            String registrable = labels[labels.length - 2] + "." + labels[labels.length - 1];
            origins.add("https://evil" + registrable);
        }
        return origins;
    }

    private List<Finding> testDebugEndpoints(EndpointInfo endpoint, HttpClient httpClient) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = endpoint.getBaseUrl();

        if (baseUrl == null || baseUrl.isEmpty()) return findings;

        String cleanBase = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        Set<String> probed = probedDebugBaseUrls.computeIfAbsent(httpClient, k -> ConcurrentHashMap.newKeySet());
        if (!probed.add(cleanBase)) {
            return findings;
        }

        for (String debugPath : DEBUG_ENDPOINTS) {
            String testUrl = cleanBase + debugPath;
            try {
                // A 2xx here only means the path is exposed if this target actually
                // distinguishes real paths from unknown ones. An SPA/reverse-proxy catch-all
                // answers 200 with the same app shell for all 30 of the paths probed below, and
                // an API gateway default route answers 200 with a JSON "not found" envelope —
                // either way every single probe would otherwise be reported, most of them HIGH.
                // Sent without credentials first, since the finding says "publicly accessible".
                // Each response is compared with an unknown-path baseline fetched the same way
                // (anonymous or with credentials), so a login wall that answers every anonymous
                // request with the same sign-in page is not read as 30 exposed endpoints.
                AnonymousFirstProbe.Result probe = AnonymousFirstProbe.probe(httpClient, testUrl,
                        () -> httpClient.getWithStatusNoAuth(testUrl),
                        () -> httpClient.getWithStatus(testUrl, Map.of()),
                        r -> r.isSuccess() && !r.getBody().isEmpty()
                                && !softNotFoundDetector.looksLikeUnknownPath(cleanBase, httpClient, r, true));
                HttpResponse response = probe.response();

                if (response != null && response.isSuccess()
                        && !response.getBody().isEmpty()
                        && !softNotFoundDetector.looksLikeUnknownPath(cleanBase, httpClient, response,
                                probe.anonymous())) {
                    boolean conventionallyPublic = CONVENTIONALLY_PUBLIC_ENDPOINTS.contains(debugPath);
                    boolean anonymous = probe.anonymous();
                    Severity severity = conventionallyPublic
                            ? (anonymous ? Severity.LOW : Severity.INFO)
                            : (anonymous ? Severity.HIGH : Severity.MEDIUM);
                    Finding finding = new Finding(
                            UUID.randomUUID().toString(),
                            anonymous ? "Debug/Diagnostic Endpoint Exposed"
                                    : "Debug/Diagnostic Endpoint Exposed" + probe.suffix(),
                            String.format("The debug or diagnostic endpoint '%s' %s " +
                                    "and returned a non-empty response.%s",
                                    debugPath,
                                    anonymous ? "is publicly accessible"
                                            : "rejected a request without credentials but answered one sent " +
                                              probe.sentWith(),
                                    conventionallyPublic
                                            ? " This path is conventionally public (e.g. container " +
                                              "orchestration health checks) — verify it doesn't leak " +
                                              "internal details beyond a basic status."
                                            : " Debug endpoints can expose sensitive configuration, " +
                                              "environment variables, internal routes, and system internals."),
                            severity,
                            getId(),
                            "GET " + debugPath,
                            conventionallyPublic
                                    ? "Confirm this endpoint returns only a minimal status payload with no " +
                                      "environment, configuration, or internal implementation details."
                                    : "Disable or restrict access to debug endpoints in production environments. " +
                                      "If these endpoints are required, protect them with authentication and " +
                                      "restrict access to internal networks or VPN only."
                    );
                    finding.setRequestDetails("GET " + testUrl +
                            (anonymous ? " (no credentials)" : " (" + probe.sentWith() + ")"));
                    finding.setResponseDetails("HTTP " + response.getStatusCode() +
                            "; body length: " + response.getBody().length());
                    findings.add(finding);
                }
            } catch (Exception e) {
                logger.debug("Error testing debug endpoint {}: {}", testUrl, e.getMessage());
            }
        }

        return findings;
    }

    private List<Finding> testVerboseErrors(EndpointInfo endpoint, HttpClient httpClient) {
        List<Finding> findings = new ArrayList<>();

        // Trigger potential error by sending a malformed request
        List<String> malformedPayloads = List.of(
                "not-json{{{",
                "{\"id\": \"not-a-number\", \"data\": null}",
                "' OR '1'='1",
                "<script>alert(1)</script>"
        );

        for (String payload : malformedPayloads) {
            try {
                HttpResponse response = endpoint.getMethod().equalsIgnoreCase("GET")
                        ? httpClient.getWithStatus(endpoint.getFullUrl()
                                + (endpoint.getFullUrl().contains("?") ? "&" : "?") + "q=" + urlEncode(payload), Map.of())
                        : httpClient.postWithStatus(endpoint.getFullUrl(), Map.of(), "application/json", payload);

                if (response != null && response.isServerError()) {
                    String body = response.getBody().toLowerCase();
                    List<String> foundPatterns = new ArrayList<>();

                    for (String pattern : ERROR_SENSITIVE_PATTERNS) {
                        if (body.contains(pattern.toLowerCase())) {
                            foundPatterns.add(pattern);
                        }
                    }
                    // Value-shaped patterns require the keyword to be followed by ":" or "=" —
                    // a generic message like "invalid API key" doesn't match, but an actual
                    // disclosed value like "password": "hunter2" or apiKey=abc123 does.
                    for (String valuePattern : ERROR_SENSITIVE_VALUE_PATTERNS) {
                        if (Pattern.compile(valuePattern).matcher(body).find()) {
                            foundPatterns.add(valuePattern.replaceAll("[\\[\\]\"'?:=\\\\+-]", "").trim());
                        }
                    }

                    if (!foundPatterns.isEmpty()) {
                        Finding finding = new Finding(
                                UUID.randomUUID().toString(),
                                "Verbose Error Messages Exposing Sensitive Information",
                                "The API returns verbose error messages containing sensitive implementation " +
                                "details: " + String.join(", ", foundPatterns) + ". This information " +
                                "aids attackers in understanding the application internals.",
                                Severity.MEDIUM,
                                getId(),
                                endpoint.getMethod() + " " + endpoint.getPath(),
                                "Implement custom error handling that returns generic error messages to clients. " +
                                "Log detailed error information server-side only. Never expose stack traces, " +
                                "internal paths, framework names, or database details in API responses."
                        );
                        finding.setEvidence("Error patterns found: " + String.join(", ", foundPatterns));
                        findings.add(finding);
                        break;
                    }
                }
            } catch (Exception e) {
                logger.debug("Error testing verbose errors on {}: {}", endpoint, e.getMessage());
            }
        }

        return findings;
    }

    private String urlEncode(String value) {
        return value.replace("&", "%26").replace("=", "%3D").replace("+", "%2B")
                .replace(" ", "%20").replace("<", "%3C").replace(">", "%3E")
                .replace("'", "%27").replace("\"", "%22");
    }
}
