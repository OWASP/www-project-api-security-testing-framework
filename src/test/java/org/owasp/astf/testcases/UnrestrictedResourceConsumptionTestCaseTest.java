package org.owasp.astf.testcases;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.owasp.astf.core.EndpointInfo;
import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.http.HttpResponse;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.Severity;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@DisplayName("Unrestricted Resource Consumption Test Case Tests")
class UnrestrictedResourceConsumptionTestCaseTest {

    @Mock private HttpClient httpClient;
    private UnrestrictedResourceConsumptionTestCase testCase;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        testCase = new UnrestrictedResourceConsumptionTestCase();
    }

    @Test
    @DisplayName("Should have correct metadata")
    void testMetadata() {
        assertEquals("ASTF-API4-2023", testCase.getId());
        assertEquals("Unrestricted Resource Consumption", testCase.getName());
        assertNotNull(testCase.getDescription());
    }

    @Test
    @DisplayName("Should detect missing rate limiting")
    void testMissingRateLimit() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "GET");

        // All requests succeed with no 429
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"users\":[]}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Rate Limiting")),
                "Should detect missing rate limiting");
    }

    @Test
    @DisplayName("Should add the page size to an existing query string")
    void testPageSizeKeepsQueryString() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users?team=7", "GET");
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"users\":[]}", Map.of()));

        testCase.execute(endpoint, httpClient);

        verify(httpClient).getWithStatus(eq("/api/users?team=7&limit=10000"), anyMap());
    }

    @Test
    @DisplayName("Should not flag endpoints with proper rate limiting")
    void testRateLimitingPresent() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "GET");

        // Returns 429 after a few requests
        final int[] count = {0};
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenAnswer(inv -> {
                    count[0]++;
                    if (count[0] >= 5) {
                        return new HttpResponse(429, "{\"error\":\"Too Many Requests\"}", Map.of());
                    }
                    return new HttpResponse(200, "{\"users\":[]}", Map.of());
                });

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Rate Limiting")),
                "Should not flag endpoints with rate limiting");
    }

    @Test
    @DisplayName("Should detect rate limiting is missing even when a rejection is a 200 with a body message, not a 429 (regression)")
    void testMissingRateLimitDetectedViaBodyEvenWithout429() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "GET");

        // Every response is HTTP 200 with a normal-looking success body — genuinely no rate
        // limiting anywhere, never a rejection of any kind.
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"users\":[]}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Rate Limiting")),
                "Should still detect missing rate limiting when every response is a genuine 200 success");
    }

    @Test
    @DisplayName("Should NOT flag missing rate limiting when a 200 response body signals rejection")
    void testNoRateLimitFindingWhen200BodySignalsRejection() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "GET");

        // Server returns HTTP 200 for every call, but explicitly says "rate limit exceeded" in
        // the body instead of using a 429 status — this must still count as rate limiting working.
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"error\":\"rate limit exceeded, please slow down\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Rate Limiting")),
                "Should not flag missing rate limiting when the body explicitly signals a rejection");
    }

    @Test
    @DisplayName("Should flag missing pagination limit when a large page-size request returns a huge JSON array")
    void testLargePaginationLimitMissing() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "GET");

        String hugeArray = "[" + "{\"id\":1,\"name\":\"user\"},".repeat(60_000) + "{\"id\":2}]";
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, hugeArray, Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Missing Pagination Limit")),
                "Should flag missing pagination limit for an oversized JSON array response");
    }

    @Test
    @DisplayName("Should NOT flag missing pagination limit when the large response isn't JSON data")
    void testNoLargePaginationFindingForNonJsonBody() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "GET");

        // A large HTML error/fallback page, not real API data
        String hugeHtml = "<html><body>" + "error ".repeat(200_000) + "</body></html>";
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, hugeHtml, Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Missing Pagination Limit")),
                "Should not flag missing pagination limit for a large non-JSON (HTML) response");
    }

    @Test
    @DisplayName("Should flag missing pagination metadata on a large collection response with no pagination indicators")
    void testMissingPaginationMetadata() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "GET");

        String hugeArrayNoMetadata = "[" + "{\"id\":1,\"name\":\"user\"},".repeat(6_000) + "{\"id\":2}]";
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, hugeArrayNoMetadata, Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Missing Pagination on Collection")),
                "Should flag missing pagination metadata for a large response with no pagination indicators");
    }

    @Test
    @DisplayName("Should NOT flag missing pagination metadata when the response includes pagination fields")
    void testNoMissingPaginationFindingWhenMetadataPresent() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "GET");

        String hugeArrayWithMetadata = "{\"total\":6000,\"page\":1,\"users\":[" +
                "{\"id\":1,\"name\":\"user\"},".repeat(6_000) + "{\"id\":2}]}";
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, hugeArrayWithMetadata, Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Missing Pagination on Collection")),
                "Should not flag missing pagination metadata when the response already includes pagination fields");
    }

    @Test
    @DisplayName("Should not test rate limiting on non-GET endpoints")
    void testSkipsNonGetForRateLimit() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "POST");

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        // Rate limiting test is only for GET; no requests should be made
        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Rate Limiting")),
                "Should not test rate limiting on POST endpoints");
    }

    @Test
    @DisplayName("Should handle exceptions during rate limit testing")
    void testExceptionHandling() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "GET");

        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenThrow(new IOException("Connection failed"));

        assertDoesNotThrow(() -> testCase.execute(endpoint, httpClient));
    }

    private static final String BYPASS_TITLE = "Rate Limiting Bypassed With Spoofed Client-IP Headers";

    /**
     * Limits plain requests from the 5th on. Requests with X-Forwarded-For are answered with
     * {@code spoofedStatus}. {@code plainAfterSpoofed} is what plain requests get once any spoofed
     * request was seen (lets a test reset the window mid-probe).
     */
    private void limiter(int spoofedStatus, int plainAfterSpoofed) throws IOException {
        final int[] plain = {0};
        final boolean[] sawSpoofed = {false};
        when(httpClient.getWithStatus(anyString(), anyMap())).thenAnswer(inv -> {
            Map<String, String> headers = inv.getArgument(1);
            if (headers.containsKey("X-Forwarded-For")) {
                sawSpoofed[0] = true;
                return new HttpResponse(spoofedStatus, spoofedStatus == 429
                        ? "{\"error\":\"Too Many Requests\"}" : "{\"users\":[]}", Map.of());
            }
            if (sawSpoofed[0]) {
                return new HttpResponse(plainAfterSpoofed, plainAfterSpoofed == 429
                        ? "{\"error\":\"Too Many Requests\"}" : "{\"users\":[]}", Map.of());
            }
            plain[0]++;
            return plain[0] >= 5
                    ? new HttpResponse(429, "{\"error\":\"Too Many Requests\"}", Map.of())
                    : new HttpResponse(200, "{\"users\":[]}", Map.of());
        });
    }

    @Test
    @DisplayName("Limiter that trusts X-Forwarded-For is reported as bypassed")
    void testRateLimitBypassedWithSpoofedIp() throws IOException {
        limiter(200, 429);

        List<Finding> findings = testCase.execute(new EndpointInfo("/api/users", "GET"), httpClient);

        List<Finding> bypass = findings.stream().filter(f -> f.getTitle().equals(BYPASS_TITLE)).toList();
        assertEquals(1, bypass.size());
        assertEquals(Severity.MEDIUM, bypass.get(0).getSeverity());
        assertTrue(bypass.get(0).getEvidence().contains("5/5"));
        assertTrue(findings.stream().noneMatch(f -> f.getTitle().equals("Missing Rate Limiting")));
    }

    @Test
    @DisplayName("Spoofed requests that are limited too are not reported")
    void testSpoofedRequestsAlsoLimited() throws IOException {
        limiter(429, 429);

        List<Finding> findings = testCase.execute(new EndpointInfo("/api/users", "GET"), httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().equals(BYPASS_TITLE)));
    }

    @Test
    @DisplayName("A window that resets during the spoofed requests is not taken for a bypass")
    void testWindowResetIsNotABypass() throws IOException {
        limiter(200, 200);

        List<Finding> findings = testCase.execute(new EndpointInfo("/api/users", "GET"), httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().equals(BYPASS_TITLE)));
    }

    @Test
    @DisplayName("Spoofed-address requests carry every client-IP header with the same documentation address")
    void testSpoofedRequestHeaders() throws IOException {
        limiter(200, 429);

        testCase.execute(new EndpointInfo("/api/users", "GET"), httpClient);

        verify(httpClient).getWithStatus(anyString(), argThat(h ->
                UnrestrictedResourceConsumptionTestCase.CLIENT_IP_HEADERS.stream()
                        .allMatch(name -> "203.0.113.10".equals(h.get(name)))));
    }

    private static final String PATH_BYPASS_TITLE = "Rate Limiting Bypassed With Path Variants";

    /**
     * Counts plain requests to the original URL /api/users and limits them from the 5th on. Any
     * other URL gets {@code variantStatus} with {@code variantBody}. {@code originalAfterVariant}
     * is what the original URL gets once a variant was requested (lets a test reset the window).
     */
    private void pathLimiter(int variantStatus, String variantBody, int originalAfterVariant) throws IOException {
        final int[] original = {0};
        final boolean[] sawVariant = {false};
        when(httpClient.getWithStatus(anyString(), anyMap())).thenAnswer(inv -> {
            String url = inv.getArgument(0);
            if (!url.equals("/api/users")) {
                sawVariant[0] = true;
                return new HttpResponse(variantStatus, variantBody, Map.of());
            }
            if (sawVariant[0]) {
                return new HttpResponse(originalAfterVariant, originalAfterVariant == 429
                        ? "{\"error\":\"Too Many Requests\"}" : "{\"users\":[]}", Map.of());
            }
            original[0]++;
            return original[0] >= 5
                    ? new HttpResponse(429, "{\"error\":\"Too Many Requests\"}", Map.of())
                    : new HttpResponse(200, "{\"users\":[]}", Map.of());
        });
    }

    @Test
    @DisplayName("Path variants of a URL change only its last segment and what follows")
    void testPathVariants() {
        assertEquals(List.of(
                "https://api.example.com/v1/users/",
                "https://api.example.com/v1/USERS",
                "https://api.example.com/v1//users",
                "https://api.example.com/v1/users?astf_v=1",
                "https://api.example.com/v1/users;astf"),
                UnrestrictedResourceConsumptionTestCase.pathVariants("https://api.example.com/v1/users"));
        assertEquals(List.of(
                "https://api.example.com/v1/users?page=1",
                "https://api.example.com/v1/USERS/?page=1",
                "https://api.example.com/v1//users/?page=1",
                "https://api.example.com/v1/users/?page=1&astf_v=1",
                "https://api.example.com/v1/users/;astf?page=1"),
                UnrestrictedResourceConsumptionTestCase.pathVariants("https://api.example.com/v1/users/?page=1"));
        assertFalse(UnrestrictedResourceConsumptionTestCase.pathVariants("/api/v1/42")
                .contains("/api/v1/42"), "a segment without letters gets no case variant");
        assertEquals(4, UnrestrictedResourceConsumptionTestCase.pathVariants("/api/v1/42").size());
        assertTrue(UnrestrictedResourceConsumptionTestCase.pathVariants("https://api.example.com/").isEmpty());
        assertTrue(UnrestrictedResourceConsumptionTestCase.pathVariants("https://api.example.com").isEmpty());
    }

    @Test
    @DisplayName("Limiter keyed on the path string is reported as bypassed with path variants")
    void testRateLimitBypassedWithPathVariants() throws IOException {
        pathLimiter(200, "{\"users\":[]}", 429);

        List<Finding> findings = testCase.execute(new EndpointInfo("/api/users", "GET"), httpClient);

        List<Finding> bypass = findings.stream().filter(f -> f.getTitle().equals(PATH_BYPASS_TITLE)).toList();
        assertEquals(1, bypass.size());
        assertEquals(Severity.MEDIUM, bypass.get(0).getSeverity());
        assertTrue(bypass.get(0).getEvidence().contains("(5/5)"));
        assertTrue(bypass.get(0).getEvidence().contains("/api/USERS"));
        assertTrue(findings.stream().noneMatch(f -> f.getTitle().equals("Missing Rate Limiting")));
        assertTrue(findings.stream().noneMatch(f -> f.getTitle().equals(BYPASS_TITLE)));
    }

    @Test
    @DisplayName("Path variants that are limited too are not reported")
    void testPathVariantsAlsoLimited() throws IOException {
        pathLimiter(429, "{\"error\":\"Too Many Requests\"}", 429);

        List<Finding> findings = testCase.execute(new EndpointInfo("/api/users", "GET"), httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().equals(PATH_BYPASS_TITLE)));
    }

    @Test
    @DisplayName("An HTML fallback page for unknown paths is not taken for an accepted variant")
    void testHtmlFallbackIsNotAPathBypass() throws IOException {
        pathLimiter(200, "<!doctype html><html><body>Not found</body></html>", 429);

        List<Finding> findings = testCase.execute(new EndpointInfo("/api/users", "GET"), httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().equals(PATH_BYPASS_TITLE)));
    }

    @Test
    @DisplayName("A window that resets during the path variants is not taken for a bypass")
    void testWindowResetIsNotAPathBypass() throws IOException {
        pathLimiter(200, "{\"users\":[]}", 200);

        List<Finding> findings = testCase.execute(new EndpointInfo("/api/users", "GET"), httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().equals(PATH_BYPASS_TITLE)));
    }
}
