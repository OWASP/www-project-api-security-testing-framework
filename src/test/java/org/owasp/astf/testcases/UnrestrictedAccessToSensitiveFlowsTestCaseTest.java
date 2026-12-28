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
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link UnrestrictedAccessToSensitiveFlowsTestCase} (OWASP API6:2023).
 */
@DisplayName("Unrestricted Access to Sensitive Business Flows Test Case Tests")
class UnrestrictedAccessToSensitiveFlowsTestCaseTest {

    @Mock
    private HttpClient httpClient;

    private UnrestrictedAccessToSensitiveFlowsTestCase testCase;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        testCase = new UnrestrictedAccessToSensitiveFlowsTestCase();
    }

    // -------------------------------------------------------------------------
    // Helper factories
    // -------------------------------------------------------------------------

    private static HttpResponse ok() {
        return new HttpResponse(200, "{\"data\":\"ok\"}", Map.of());
    }

    private static HttpResponse notFound() {
        return new HttpResponse(404, "{}", Map.of());
    }

    private static HttpResponse rateLimited() {
        return new HttpResponse(429, "{\"error\":\"rate limited\"}", Map.of());
    }

    // -------------------------------------------------------------------------
    // Tests
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("Should have correct ID, name, and non-null description")
    void testMetadata() {
        assertEquals("ASTF-API6-2023", testCase.getId());
        assertEquals("Unrestricted Access to Sensitive Business Flows", testCase.getName());
        assertNotNull(testCase.getDescription());
    }

    @Test
    @DisplayName("Should report HIGH finding when sensitive path accepts 10+ automated POST requests")
    void testSensitivePathRateLimitMissing() throws IOException {
        // /api/checkout contains "checkout" — a sensitive flow pattern
        EndpointInfo endpoint = new EndpointInfo("/api/checkout", "POST");

        // The implementation sends exactly 10 requests; mock all 10 to return 200
        HttpResponse ok = ok();
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok, ok, ok, ok, ok, ok, ok, ok, ok, ok);

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertFalse(findings.isEmpty(), "Should report findings when rate limiting is absent");
        assertTrue(
                findings.stream().anyMatch(f -> f.getTitle().contains("Rate Limiting")
                        || f.getTitle().contains("Without Rate Limiting")),
                "Should have a rate-limiting finding");
    }

    @Test
    @DisplayName("Should NOT report rate-limit finding when server returns 429 on first request")
    void testSensitivePathRateLimitPresent() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/checkout", "POST");

        // First call triggers 429 — server enforces rate limiting
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(rateLimited());

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertFalse(
                findings.stream().anyMatch(f -> f.getTitle().contains("Rate Limiting")
                        || f.getTitle().contains("Without Rate Limiting")),
                "Should NOT report rate-limit finding when 429 is returned");
    }

    @Test
    @DisplayName("Should return no findings for non-sensitive paths (skipped entirely)")
    void testNonSensitivePathSkipped() throws IOException {
        // /api/products does not contain any sensitive flow pattern
        EndpointInfo endpoint = new EndpointInfo("/api/products", "GET");

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.isEmpty(), "Non-sensitive paths should produce no findings");
    }

    @Test
    @DisplayName("Login and password-reset flows, which TESTING_GUIDELINES.md says API6 covers, are exercised (#175)")
    void testCredentialFlowsAreRecognisedAsSensitive() throws IOException {
        for (String path : List.of("/api/v1/login", "/auth/signin", "/api/sign-in", "/account/password",
                "/api/v1/password/reset", "/api/forgot-password")) {
            org.mockito.Mockito.reset(httpClient);
            HttpResponse ok = ok();
            when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                    .thenReturn(ok, ok, ok, ok, ok, ok, ok, ok, ok, ok);

            List<Finding> findings = testCase.execute(new EndpointInfo(path, "POST"), httpClient);

            assertTrue(
                    findings.stream().anyMatch(f -> f.getTitle().contains("Rate Limiting")),
                    path + " is a credential flow and must be tested for missing rate limiting, got: " + findings);
        }
    }

    @Test
    @DisplayName("Short words inside unrelated path words (/separate, /likelihood, /generate, /payload) are not sensitive flows (#175)")
    void testShortWordsInsideOtherWordsAreNotSensitive() throws IOException {
        for (String path : List.of("/api/separate", "/api/likelihood", "/api/generate", "/api/payload",
                "/api/moderate", "/api/shareholders")) {
            org.mockito.Mockito.reset(httpClient);

            List<Finding> findings = testCase.execute(new EndpointInfo(path, "POST"), httpClient);

            assertTrue(findings.isEmpty(), path + " must be skipped, got: " + findings);
            org.mockito.Mockito.verifyNoInteractions(httpClient);
        }
    }

    @Test
    @DisplayName("The same short words as a whole path word, plural, or camelCase part are still tested (#175)")
    void testShortWordsAsWholeWordsStillSensitive() throws IOException {
        for (String path : List.of("/api/like", "/api/likes", "/api/v1/pay", "/api/pay-now", "/api/payNow",
                "/api/votes", "/api/rate", "/api/{id}/share", "/api/items/shared", "/api/buy", "/api/payments",
                "/api/posts/{id}/upvote", "/api/posts/{id}/downvote", "/api/ratings", "/api/rating", "/api/voting",
                "/api/sharing", "/api/unlike", "/api/repay", "/api/prepay", "/api/buyer", "/api/dislike")) {
            org.mockito.Mockito.reset(httpClient);
            HttpResponse ok = ok();
            when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                    .thenReturn(ok, ok, ok, ok, ok, ok, ok, ok, ok, ok);

            List<Finding> findings = testCase.execute(new EndpointInfo(path, "POST"), httpClient);

            assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Rate Limiting")),
                    path + " must still be tested, got: " + findings);
        }
    }

    @Test
    @DisplayName("Should report MEDIUM finding when bot protection headers are absent on sensitive path")
    void testBotProtectionMissing() throws IOException {
        // /api/register contains "register" — a sensitive flow pattern
        EndpointInfo endpoint = new EndpointInfo("/api/register", "POST");

        // All calls (10 abuse probes + 1 bot-protection probe) return 200 with empty headers
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok());

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertFalse(findings.isEmpty(), "Should report findings when bot protection is absent");
        assertTrue(
                findings.stream().anyMatch(f -> f.getTitle().contains("Bot Protection")),
                "Should have a bot protection finding");
    }

    @Test
    @DisplayName("Should NOT report bot protection finding when X-RateLimit-Limit header is present")
    void testBotProtectionPresent() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/register", "POST");

        // Response includes the X-RateLimit-Limit header — bot protection is in place
        HttpResponse responseWithRateLimitHeader = new HttpResponse(
                200,
                "{\"data\":\"ok\"}",
                Map.of("X-RateLimit-Limit", List.of("10"))
        );

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(responseWithRateLimitHeader);

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertFalse(
                findings.stream().anyMatch(f -> f.getTitle().contains("Bot Protection")),
                "Should NOT report bot protection finding when header is present");
    }

    @Test
    @DisplayName("Should handle IOException gracefully and return empty findings")
    void testExceptionHandledGracefully() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/checkout", "POST");

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenThrow(new IOException("Connection refused"));

        // Must not propagate the exception
        List<Finding> findings = assertDoesNotThrow(() -> testCase.execute(endpoint, httpClient));
        assertNotNull(findings);
    }
    @Test
    @DisplayName("All-422 burst is INFO inconclusive, not HIGH missing rate limiting")
    void testAll422IsInconclusiveNotHigh() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/register", "POST");
        HttpResponse unprocessable = new HttpResponse(422, "{\"error\":\"validation failed\"}", Map.of());

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(unprocessable);

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getSeverity() == Severity.HIGH
                        && (f.getTitle().contains("Rate Limiting")
                        || f.getTitle().contains("Without Rate Limiting"))),
                "Validation rejections must not be reported as missing rate limiting");
        assertTrue(findings.stream().anyMatch(f -> f.getSeverity() == Severity.INFO
                        && f.getTitle().contains("Inconclusive")
                        && f.getDescription().contains("requestBody")),
                "Should report INFO inconclusive when every attempt is rejected as invalid");
    }

    @Test
    @DisplayName("All-422 burst with a configured sample body is MEDIUM (failed guesses never throttled)")
    void testAll422WithRealBodyIsMedium() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/otp/verify", "POST", "application/json",
                "{\"phone\":\"+15550100\",\"code\":\"000000\"}", false);
        endpoint.setBaseUrl("https://api.example.com");
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(new HttpResponse(422, "{\"error\":\"invalid code\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Not Throttled")
                && f.getSeverity() == Severity.MEDIUM));
        assertTrue(findings.stream().noneMatch(f -> f.getSeverity() == Severity.HIGH));
    }

    @Test
    @DisplayName("All-404 burst (path not served) produces no rate-limit finding")
    void testAll404IsNotReported() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/otp/verify", "POST", "application/json",
                "{\"code\":\"000000\"}", false);
        endpoint.setBaseUrl("https://api.example.com");
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(new HttpResponse(404, "{\"error\":\"not found\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Throttled")
                || f.getTitle().contains("Rate Limiting")));
    }

    @Test
    @DisplayName("2xx burst with no throttle still reports HIGH missing rate limiting")
    void testAcceptedBurstStillHigh() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/checkout", "POST");
        HttpResponse ok = ok();
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok, ok, ok, ok, ok, ok, ok, ok, ok, ok);

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getSeverity() == Severity.HIGH
                        && f.getTitle().contains("Without Rate Limiting")),
                "Accepted 2xx burst without throttle must still be HIGH");
    }

    @Test
    @DisplayName("429 mid-burst produces no rate-limit finding")
    void test429MidBurstProducesNone() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/checkout", "POST");
        HttpResponse ok = ok();
        HttpResponse limited = rateLimited();

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok, ok, ok, limited);

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Rate Limiting")
                        || f.getTitle().contains("Without Rate Limiting")
                        || f.getTitle().contains("Inconclusive")),
                "A 429 mid-burst means protection worked; no rate-limit or inconclusive finding");
    }

    @Test
    @DisplayName("Body-level throttle marker on 200 counts as rate limiting present")
    void testBodyLevelThrottleMarkerCounts() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/checkout", "POST");
        HttpResponse ok = ok();
        HttpResponse throttledBody = new HttpResponse(200,
                "{\"error\":\"rate limit exceeded, please slow down\"}", Map.of());

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok, ok, throttledBody);

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Without Rate Limiting")),
                "A 200 body that signals throttling must count as rate limiting present");
    }
}
