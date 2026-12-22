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

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@DisplayName("Broken Object Level Authorization Test Case Tests")
class BrokenObjectLevelAuthorizationTestCaseTest {

    @Mock private HttpClient httpClient;
    private BrokenObjectLevelAuthorizationTestCase testCase;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        testCase = new BrokenObjectLevelAuthorizationTestCase();
    }

    @Test
    @DisplayName("Should have correct metadata")
    void testMetadata() {
        assertEquals("ASTF-API1-2023", testCase.getId());
        assertEquals("Broken Object Level Authorization", testCase.getName());
        assertNotNull(testCase.getDescription());
    }

    @Test
    @DisplayName("Should not find issues when alternate ID returns 404")
    void testNoBolaWhenAltIdNotFound() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users/123", "GET");
        endpoint.setBaseUrl("https://example.com");

        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(404, "{\"error\":\"not found\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);
        assertTrue(findings.isEmpty());
    }

    @Test
    @DisplayName("Should detect BOLA when alternate numeric ID returns 200")
    void testBolaWithNumericId() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users/42", "GET");
        endpoint.setBaseUrl("https://example.com");

        // Both original and alternate IDs return 200
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"id\":1,\"name\":\"User\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);
        assertFalse(findings.isEmpty(), "Should detect BOLA");
        assertTrue(findings.get(0).getTitle().contains("Broken Object Level Authorization"));
    }

    @Test
    @DisplayName("Should return empty for paths without resource IDs")
    void testNoIdsInPath() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users", "GET");

        List<Finding> findings = testCase.execute(endpoint, httpClient);
        assertTrue(findings.isEmpty(), "No IDs in path means no BOLA test possible");
    }

    @Test
    @DisplayName("Should detect BOLA with UUID substitution")
    void testBolaWithUuid() throws IOException {
        EndpointInfo endpoint = new EndpointInfo(
                "/api/orders/550e8400-e29b-41d4-a716-446655440000", "GET");
        endpoint.setBaseUrl("https://example.com");

        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"orderId\":\"any\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);
        assertFalse(findings.isEmpty(), "Should detect UUID-based BOLA");
    }

    @Test
    @DisplayName("Should detect real cross-user BOLA when a secondary identity accesses the same object (regression, #87)")
    void testCrossUserBolaDetected() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/orders/42", "GET");
        endpoint.setBaseUrl("https://example.com");

        // A secondary identity is configured.
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        // Both the primary request and the secondary-identity-only request to the exact same
        // object ID succeed, with no ID substitution involved at all.
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"orderId\":42,\"owner\":\"someone-else\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), any(), any()))
                .thenReturn(new HttpResponse(200, "{\"orderId\":42,\"owner\":\"someone-else\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Cross-User Access Confirmed")),
                "Should detect BOLA when a second identity accesses the same object without ID substitution");
    }

    @Test
    @DisplayName("Should NOT run cross-user BOLA check when no secondary identity is configured")
    void testNoCrossUserBolaWithoutSecondaryIdentity() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/orders/42", "GET");
        endpoint.setBaseUrl("https://example.com");

        // hasSecondaryIdentity() defaults to false (Mockito's default for unstubbed boolean
        // methods), simulating no --secondary-token configured.
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(404, "{}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Cross-User Access Confirmed")),
                "Should not attempt cross-user BOLA testing when no secondary identity is configured");
    }

    @Test
    @DisplayName("Should NOT flag cross-user BOLA when the secondary identity is rejected")
    void testNoCrossUserBolaWhenSecondaryRejected() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/orders/42", "GET");
        endpoint.setBaseUrl("https://example.com");

        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        // Primary succeeds; secondary is correctly rejected with 403 — proper authorization.
        when(httpClient.getWithStatus(argThat(url -> true), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"orderId\":42}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), any(), any()))
                .thenReturn(new HttpResponse(403, "{\"error\":\"forbidden\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Cross-User Access Confirmed")),
                "Should not flag cross-user BOLA when the secondary identity is correctly rejected");
    }

    @Test
    @DisplayName("Resolves an unresolved path template (e.g. VAmPI's {book_title}) to a real value and detects BOLA (regression, #95)")
    void testResolvesTemplatePlaceholderAndDetectsCrossUserBola() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/books/v1/{book_title}", "GET", "application/json", null, true);
        endpoint.setBaseUrl("https://example.com");

        when(httpClient.hasSecondaryIdentity()).thenReturn(true);

        // The collection endpoint (placeholder segment + everything after it stripped) returns
        // a list of real books — "bookTitle82" is the plausible identifier to resolve to.
        when(httpClient.getWithStatus(eq("https://example.com/books/v1"), eq(Map.of())))
                .thenReturn(new HttpResponse(200,
                        "[{\"book_title\":\"bookTitle82\",\"secret_content\":\"top secret\"}]", Map.of()));

        // Both identities can read the resolved, real object with no ID substitution.
        when(httpClient.getWithStatus(eq("https://example.com/books/v1/bookTitle82"), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"secret_content\":\"top secret\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), eq("https://example.com/books/v1/bookTitle82"),
                any(), any()))
                .thenReturn(new HttpResponse(200, "{\"secret_content\":\"top secret\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Cross-User Access Confirmed")),
                "Should resolve {book_title} to a real value and detect the cross-user BOLA on it");
    }

    @Test
    @DisplayName("Falls back to the original (unresolved) endpoint when the collection lookup fails")
    void testTemplatePlaceholderResolutionFailsGracefully() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/books/v1/{book_title}", "GET", "application/json", null, true);
        endpoint.setBaseUrl("https://example.com");

        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        // Collection lookup fails (404) — nothing to resolve to.
        when(httpClient.getWithStatus(eq("https://example.com/books/v1"), eq(Map.of())))
                .thenReturn(new HttpResponse(404, "", Map.of()));

        assertDoesNotThrow(() -> testCase.execute(endpoint, httpClient));
        List<Finding> findings = testCase.execute(endpoint, httpClient);
        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Cross-User Access Confirmed")),
                "Should not attempt BOLA testing on a still-unresolved placeholder path");
    }

    @Test
    @DisplayName("Cross-user PUT sends a realistic body instead of '{}' (regression: VAmPI password-change gap)")
    void testCrossUserBolaOnPutUsesRealisticBodyNotEmpty() throws IOException {
        // VAmPI's password-change endpoint resolves and is reachable, but sending an empty "{}"
        // body never exercises the actual password-change semantics the vulnerability is about.
        EndpointInfo endpoint = new EndpointInfo(
                "/users/v1/name1/password", "PUT", "application/json", null, true);
        endpoint.setResolvedFromTemplate(true);
        endpoint.setBaseUrl("https://example.com");

        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getSecondaryAuthHeaders())
                .thenReturn(Map.of("Authorization", "Bearer secondary-user-token"));
        when(httpClient.isDestructiveTestingAllowed()).thenReturn(true);
        when(httpClient.putWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(new HttpResponse(200, "{\"message\":\"password updated\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("PUT"), anyString(), anyString(), anyString()))
                .thenReturn(new HttpResponse(200, "{\"message\":\"password updated\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Cross-User Access Confirmed")),
                "Should still detect cross-user access on the PUT");

        org.mockito.ArgumentCaptor<String> secondaryBody = org.mockito.ArgumentCaptor.forClass(String.class);
        org.mockito.Mockito.verify(httpClient, org.mockito.Mockito.atLeastOnce())
                .sendWithStatusAsSecondary(eq("PUT"), anyString(), anyString(), secondaryBody.capture());
        assertTrue(secondaryBody.getAllValues().stream().allMatch(body -> body.contains("password")),
                "The secondary identity's PUT must carry the same realistic body");

        assertTrue(secondaryBody.getAllValues().stream().noneMatch(body -> body.equals("{}")),
                "Should never fall back to an empty '{}' body for a state-changing request: an empty body " +
                "reaches the endpoint but never exercises password-change behavior");
    }
    private static final Map<String, String> SECONDARY = Map.of("Authorization", "Bearer secondary-user-token");

    @Test
    @DisplayName("Without --allow-destructive, a DELETE endpoint is never sent DELETE; cross-user proof uses GET")
    void testDeleteEndpointIsProbedReadOnlyByDefault() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/items/7", "DELETE", "application/json", null, true);
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getSecondaryAuthHeaders()).thenReturn(SECONDARY);
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"id\":7,\"owner\":\"alice\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), isNull(), isNull()))
                .thenReturn(new HttpResponse(200, "{\"id\":7,\"owner\":\"alice\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        verify(httpClient, never()).deleteWithStatus(anyString(), anyMap());
        verify(httpClient, never()).sendWithStatusAsSecondary(eq("DELETE"), anyString(), any(), any());
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Cross-User Access Confirmed")
                        && f.getDescription().contains("read-only GET")),
                "The GET on the same URL proves cross-user access without deleting anything");
    }

    @Test
    @DisplayName("Without --allow-destructive, ID substitution on a DELETE endpoint sends GET to the guessed IDs, never DELETE")
    void testIdSubstitutionNeverDeletesGuessedIdsByDefault() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/items/7", "DELETE");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(404, "{}", Map.of()));

        testCase.execute(endpoint, httpClient);

        verify(httpClient, never()).deleteWithStatus(anyString(), anyMap());
        verify(httpClient, atLeastOnce()).getWithStatus(eq("https://example.com/api/items/1"), anyMap());
    }

    @Test
    @DisplayName("Write endpoint with no GET handler: reports the held-back check as INFO instead of dropping it")
    void testHeldBackCheckIsReported() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/users/v1/name1/password", "PUT", "application/json", null, true);
        endpoint.setResolvedFromTemplate(true);
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getSecondaryAuthHeaders()).thenReturn(SECONDARY);
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(405, "{\"error\":\"method not allowed\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        verify(httpClient, never()).putWithStatus(anyString(), anyMap(), anyString(), anyString());
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Held Back")
                        && f.getSeverity() == org.owasp.astf.core.result.Severity.INFO
                        && f.getDescription().contains("--allow-destructive")),
                "The report must say which check did not run and how to run it");
    }

    @Test
    @DisplayName("With --allow-destructive on a stateful API, the secondary DELETE is sent first and BOLA is found")
    void testStatefulDeleteFoundWhenSecondaryGoesFirst() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/items/7", "DELETE", "application/json", null, true);
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getSecondaryAuthHeaders()).thenReturn(SECONDARY);
        when(httpClient.isDestructiveTestingAllowed()).thenReturn(true);
        // The object can be deleted once; afterwards it is gone (404) for everyone.
        when(httpClient.sendWithStatusAsSecondary(eq("DELETE"), eq("https://example.com/api/items/7"), isNull(), isNull()))
                .thenReturn(new HttpResponse(200, "{\"deleted\":7}", Map.of()))
                .thenReturn(new HttpResponse(404, "{}", Map.of()));
        when(httpClient.deleteWithStatus(eq("https://example.com/api/items/7"), anyMap()))
                .thenReturn(new HttpResponse(404, "{}", Map.of()));
        when(httpClient.getWithStatus(eq("https://example.com/api/items/7"), anyMap()))
                .thenReturn(new HttpResponse(404, "{}", Map.of()));
        when(httpClient.deleteWithStatus(org.mockito.ArgumentMatchers.argThat(u -> !u.endsWith("/7")), anyMap()))
                .thenReturn(new HttpResponse(404, "{}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        org.mockito.InOrder order = org.mockito.Mockito.inOrder(httpClient);
        order.verify(httpClient).sendWithStatusAsSecondary("DELETE", "https://example.com/api/items/7", null, null);
        Finding finding = findings.stream().filter(f -> f.getTitle().contains("Cross-User Access Confirmed"))
                .findFirst().orElseThrow(() -> new AssertionError("stateful cross-user DELETE must be reported"));
        assertTrue(finding.getResponseDetails().contains("no longer exists for its owner"));
    }

    @Test
    @DisplayName("Public object (also returned without credentials) is not reported as cross-user BOLA")
    void testPublicObjectIsNotCrossUserBola() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/articles/42", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getSecondaryAuthHeaders()).thenReturn(SECONDARY);
        String article = "{\"id\":42,\"title\":\"Release notes\"}";
        when(httpClient.getWithStatus(anyString(), anyMap())).thenReturn(new HttpResponse(200, article, Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(200, article, Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), isNull(), isNull()))
                .thenReturn(new HttpResponse(200, article, Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        // the check must really have run (both identities asked), otherwise "no finding" proves nothing
        verify(httpClient, atLeastOnce()).sendWithStatusAsSecondary(eq("GET"), anyString(), isNull(), isNull());

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Cross-User")),
                "An object anyone can read is not an object-level authorization failure");
    }

    @Test
    @DisplayName("Secondary identity receiving its own record (different object) is MEDIUM 'not confirmed', not CRITICAL")
    void testDifferentObjectIsNotConfirmed() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/profile/42", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getSecondaryAuthHeaders()).thenReturn(SECONDARY);
        when(httpClient.getWithStatus(anyString(), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"id\":42,\"username\":\"alice\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), isNull(), isNull()))
                .thenReturn(new HttpResponse(200, "{\"id\":43,\"username\":\"bob\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("Cross-User Access Confirmed")));
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Cross-User Access Not Confirmed")
                && f.getSeverity() == org.owasp.astf.core.result.Severity.MEDIUM));
    }

    @Test
    @DisplayName("Same object with viewer-specific fields (timestamps) is still confirmed")
    void testSameObjectWithVolatileFieldsIsConfirmed() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/orders/42", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getSecondaryAuthHeaders()).thenReturn(SECONDARY);
        when(httpClient.getWithStatus(anyString(), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"orderId\":42,\"total\":10,\"servedAt\":\"10:00:01\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), isNull(), isNull()))
                .thenReturn(new HttpResponse(200, "{\"orderId\":42,\"total\":10,\"servedAt\":\"10:00:02\"}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Cross-User Access Confirmed")));
    }

    @Test
    @DisplayName("PATCH endpoints are sent as PATCH with --allow-destructive, never silently as GET (regression)")
    void testPatchIsSentAsPatch() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/notes/5", "PATCH", "application/json", null, true);
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getSecondaryAuthHeaders()).thenReturn(SECONDARY);
        when(httpClient.isDestructiveTestingAllowed()).thenReturn(true);
        when(httpClient.sendWithStatusAsSecondary(eq("PATCH"), anyString(), anyString(), anyString()))
                .thenReturn(new HttpResponse(200, "{\"id\":5}", Map.of()));
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(405, "", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        verify(httpClient).sendWithStatusAsSecondary(eq("PATCH"), eq("https://example.com/api/notes/5"), anyString(), anyString());
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Cross-User Access Confirmed")));
    }

    @Test
    @DisplayName("Behind a gateway the read-only probe still never sends the real method (credential retry and control request)")
    void testGatewayPathsStayReadOnly() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/items/7", "DELETE", "application/json", null, true);
        endpoint.setBaseUrl("https://example.com");
        String object = "{\"id\":7,\"owner\":\"alice\"}";
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.hasApplicationCredentials()).thenReturn(true);
        when(httpClient.getApplicationCredentialHeaderNames()).thenReturn(List.of("X-API-Key"));
        when(httpClient.getWithStatus(anyString(), anyMap())).thenReturn(new HttpResponse(200, object, Map.of()));
        // the secondary token alone is refused by the gateway; with the application credential it gets the object
        when(httpClient.sendWithStatusAsSecondary(anyString(), anyString(), any(), any()))
                .thenReturn(new HttpResponse(401, "{}", Map.of()));
        when(httpClient.sendWithStatusAsSecondaryWithApplicationCredentials(anyString(), anyString(), any(), any()))
                .thenReturn(new HttpResponse(200, object, Map.of()));
        when(httpClient.sendWithStatusApplicationCredentialsOnly(anyString(), anyString(), any(), any()))
                .thenReturn(new HttpResponse(401, "{}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("secondary token with the application API key")),
                "the gateway finding must still be produced: " + findings);
        verify(httpClient, never()).sendWithStatusAsSecondary(eq("DELETE"), anyString(), any(), any());
        verify(httpClient, never()).sendWithStatusAsSecondaryWithApplicationCredentials(eq("DELETE"), anyString(), any(), any());
        verify(httpClient, never()).sendWithStatusApplicationCredentialsOnly(eq("DELETE"), anyString(), any(), any());
        verify(httpClient, never()).deleteWithStatus(anyString(), anyMap());
    }

    @Test
    @DisplayName("sameObject: identical, identifier match, wrapped object, and mismatches")
    void testSameObject() {
        assertTrue(BrokenObjectLevelAuthorizationTestCase.sameObject("{\"id\":1}", "{\"id\":1}"));
        assertTrue(BrokenObjectLevelAuthorizationTestCase.sameObject(
                "{\"data\":{\"user_id\":9,\"seen\":1}}", "{\"data\":{\"user_id\":9,\"seen\":2}}"));
        assertFalse(BrokenObjectLevelAuthorizationTestCase.sameObject("{\"id\":1}", "{\"id\":2}"));
        assertFalse(BrokenObjectLevelAuthorizationTestCase.sameObject("{\"a\":1}", "{\"a\":2}"));
        assertFalse(BrokenObjectLevelAuthorizationTestCase.sameObject("", ""));
    }

    private static boolean confirmedVia(List<Finding> findings, String where) {
        return findings.stream().anyMatch(f -> f.getTitle().contains("Cross-User Access Confirmed via " + where)
                && f.getSeverity() == org.owasp.astf.core.result.Severity.CRITICAL);
    }

    @Test
    @DisplayName("Query ?order_id= carrying the primary's id: secondary receives primary's object -> CRITICAL")
    void testQueryIdentifierCrossUser() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/orders?order_id=42", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        String order = "{\"order_id\":42,\"total\":10}";
        when(httpClient.getWithStatus(anyString(), eq(Map.of()))).thenReturn(new HttpResponse(200, order, Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class), anyMap()))
                .thenReturn(new HttpResponse(200, order, Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(401, "{}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(confirmedVia(findings, "query parameter"));
        verify(httpClient).sendWithStatusAsSecondary(eq("GET"),
                eq("https://example.com/api/orders?order_id=42"), nullable(String.class), nullable(String.class), anyMap());
    }

    @Test
    @DisplayName("Query id different from the primary's is swapped to the primary's id for the secondary request")
    void testQueryIdentifierIsSwappedToPrimaryValue() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/orders?order_id=7&page=2", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getWithStatus(anyString(), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"order_id\":42,\"total\":10}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"order_id\":42,\"total\":10}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        verify(httpClient).sendWithStatusAsSecondary(eq("GET"),
                eq("https://example.com/api/orders?order_id=42&page=2"),
                nullable(String.class), nullable(String.class), anyMap());
        assertTrue(confirmedVia(findings, "query parameter"));
    }

    @Test
    @DisplayName("Public object behind a query identifier (anonymous gets the same body) is not reported")
    void testPublicQueryObjectIsNotReported() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/articles?article_id=42", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        String article = "{\"article_id\":42,\"title\":\"Release notes\"}";
        when(httpClient.getWithStatus(anyString(), eq(Map.of()))).thenReturn(new HttpResponse(200, article, Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class), anyMap()))
                .thenReturn(new HttpResponse(200, article, Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(200, article, Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getSeverity() == org.owasp.astf.core.result.Severity.CRITICAL));
    }

    @Test
    @DisplayName("Query identifier: secondary receiving its own, different object is MEDIUM 'not confirmed'")
    void testQueryIdentifierDifferentObject() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/orders?order_id=42", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getWithStatus(anyString(), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"order_id\":42,\"owner\":\"alice\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"order_id\":43,\"owner\":\"bob\"}", Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(401, "{}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f -> f.getSeverity() == org.owasp.astf.core.result.Severity.CRITICAL));
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Not Confirmed via query parameter")
                && f.getSeverity() == org.owasp.astf.core.result.Severity.MEDIUM));
    }

    @Test
    @DisplayName("JSON body {\"accountId\":...} is swapped to the primary's id and echoed back -> CRITICAL (--allow-destructive)")
    void testBodyIdentifierCrossUser() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/statements", "POST", "application/json",
                "{\"accountId\":7,\"month\":\"jan\"}", true);
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.isDestructiveTestingAllowed()).thenReturn(true);
        String statement = "{\"accountId\":42,\"balance\":900}";
        when(httpClient.getWithStatus(anyString(), eq(Map.of()))).thenReturn(new HttpResponse(200, statement, Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("POST"), anyString(), anyString(), anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, statement, Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(401, "{}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        org.mockito.ArgumentCaptor<String> body = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(httpClient).sendWithStatusAsSecondary(eq("POST"), eq("https://example.com/api/statements"),
                eq("application/json"), body.capture(), anyMap());
        assertTrue(body.getValue().contains("\"accountId\":42") && body.getValue().contains("\"month\":\"jan\""));
        assertTrue(confirmedVia(findings, "JSON body field"));
    }

    @Test
    @DisplayName("Body identifier on a state-changing endpoint without --allow-destructive is reported as INFO, never sent")
    void testBodyIdentifierHeldBackByDefault() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/statements", "POST", "application/json",
                "{\"accountId\":7}", true);
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getWithStatus(anyString(), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"accountId\":42}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        verify(httpClient, never()).sendWithStatusAsSecondary(eq("POST"), anyString(), anyString(), anyString(), anyMap());
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Held Back")
                && f.getSeverity() == org.owasp.astf.core.result.Severity.INFO));
    }

    @Test
    @DisplayName("Query identifier on a POST endpoint without --allow-destructive is probed with GET, never POST")
    void testQueryIdentifierOnPostIsReadOnlyByDefault() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/orders/refund?order_id=42", "POST");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getWithStatus(anyString(), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"order_id\":42}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"order_id\":42}", Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(401, "{}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        verify(httpClient, never()).sendWithStatusAsSecondary(eq("POST"), anyString(), anyString(), anyString(), anyMap());
        assertTrue(confirmedVia(findings, "query parameter"));
    }

    @Test
    @DisplayName("Header X-User-Id set to the primary's id on a query endpoint: CRITICAL")
    void testHeaderIdentifierCrossUser() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/me/settings?user_id=42", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        String primaryObject = "{\"user_id\":42,\"theme\":\"dark\"}";
        when(httpClient.getWithStatus(anyString(), eq(Map.of())))
                .thenReturn(new HttpResponse(200, primaryObject, Map.of()));
        // Baseline without the identity header: secondary's own object
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"user_id\":43,\"theme\":\"light\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class),
                argThat(h -> h != null && "42".equals(h.get("X-User-Id")))))
                .thenReturn(new HttpResponse(200, primaryObject, Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(401, "{}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(confirmedVia(findings, "header X-User-Id"));
    }

    @Test
    @DisplayName("A header the server ignores (secondary gets its own data either way) produces no finding")
    void testIgnoredHeaderProducesNoFinding() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/me/settings?user_id=42", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getWithStatus(anyString(), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"user_id\":42,\"theme\":\"dark\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"user_id\":43,\"theme\":\"light\"}", Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(401, "{}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        // Query probe may report MEDIUM not-confirmed; an ignored identity header must not yield CRITICAL.
        assertTrue(findings.stream().noneMatch(f ->
                        f.getTitle().contains("via header")
                                && f.getSeverity() == org.owasp.astf.core.result.Severity.CRITICAL),
                "ignored header must not be CRITICAL, got: "
                        + findings.stream().map(Finding::getTitle).toList());
    }

    @Test
    @DisplayName("Header-only endpoint GET /api/profile trusting X-User-Id is tested")
    void testHeaderOnlyEndpointIsProbed() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/profile", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        String primaryObject = "{\"user_id\":42,\"theme\":\"dark\"}";
        when(httpClient.getWithStatus(anyString(), eq(Map.of())))
                .thenReturn(new HttpResponse(200, primaryObject, Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class)))
                .thenReturn(new HttpResponse(403, "{}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class), eq(Map.of())))
                .thenReturn(new HttpResponse(200, "{\"user_id\":43,\"theme\":\"light\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(eq("GET"), anyString(), nullable(String.class), nullable(String.class),
                argThat(h -> h != null && "42".equals(h.get("X-User-Id")))))
                .thenReturn(new HttpResponse(200, primaryObject, Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(401, "{}", Map.of()));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(confirmedVia(findings, "header X-User-Id"));
    }

    @Test
    @DisplayName("Path-identified endpoint does not send an outside-path header probe")
    void testPathIdentifiedSkipsOutsidePathHeaderProbe() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users/5", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"id\":5}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(anyString(), anyString(), nullable(String.class), nullable(String.class)))
                .thenReturn(new HttpResponse(403, "{}", Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(401, "{}", Map.of()));

        testCase.execute(endpoint, httpClient);

        verify(httpClient, never()).sendWithStatusAsSecondary(anyString(), anyString(), nullable(String.class),
                nullable(String.class), argThat(h -> h != null && h.containsKey("X-User-Id")));
    }

    @Test
    @DisplayName("Endpoint with no query, body or response identifiers sends no header probe")
    void testNoIdentifiersSkipsHeaderProbe() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/health", "GET");
        endpoint.setBaseUrl("https://example.com");
        when(httpClient.hasSecondaryIdentity()).thenReturn(true);
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(new HttpResponse(200, "{\"status\":\"ok\"}", Map.of()));
        when(httpClient.sendWithStatusAsSecondary(anyString(), anyString(), nullable(String.class), nullable(String.class)))
                .thenReturn(new HttpResponse(403, "{}", Map.of()));
        when(httpClient.getWithStatusNoAuth(anyString())).thenReturn(new HttpResponse(401, "{}", Map.of()));

        testCase.execute(endpoint, httpClient);

        verify(httpClient, never()).sendWithStatusAsSecondary(anyString(), anyString(), nullable(String.class),
                nullable(String.class), argThat(h -> h != null && h.containsKey("X-User-Id")));
    }

    @Test
    @DisplayName("Identifier helpers: names, collected values and primary value lookup")
    void testIdentifierHelpers() {
        assertTrue(BrokenObjectLevelAuthorizationTestCase.isIdentifierName("order_id"));
        assertTrue(BrokenObjectLevelAuthorizationTestCase.isIdentifierName("X-Org-Id"));
        assertFalse(BrokenObjectLevelAuthorizationTestCase.isIdentifierName("page"));
        Map<String, com.fasterxml.jackson.databind.JsonNode> ids =
                BrokenObjectLevelAuthorizationTestCase.collectIdentifiers("[{\"userId\":5,\"id\":9,\"total\":1}]");
        assertEquals(2, ids.size());
        assertEquals(5, BrokenObjectLevelAuthorizationTestCase.primaryValueFor("X-User-Id", ids).asInt());
        assertEquals(9, BrokenObjectLevelAuthorizationTestCase.primaryValueFor("order_id", ids).asInt());
        assertNull(BrokenObjectLevelAuthorizationTestCase.primaryValueFor("page", ids));
    }

    @Test
    @DisplayName("Handles exceptions gracefully")
    void testExceptionHandling() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/users/1", "GET");
        endpoint.setBaseUrl("https://example.com");

        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenThrow(new IOException("Connection failed"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);
        assertTrue(findings.isEmpty());
    }
}
