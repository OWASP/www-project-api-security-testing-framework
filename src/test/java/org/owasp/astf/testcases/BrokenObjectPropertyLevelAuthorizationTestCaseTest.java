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
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.when;

import org.mockito.ArgumentCaptor;

/**
 * Unit tests for {@link BrokenObjectPropertyLevelAuthorizationTestCase}.
 *
 * <p>Covers excessive data exposure (sensitive fields in GET responses) and mass-assignment
 * privilege escalation via POST/PUT/PATCH bodies (issue #34).</p>
 *
 * @see <a href="https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/">OWASP API3:2023</a>
 */
@DisplayName("BrokenObjectPropertyLevelAuthorization test case")
class BrokenObjectPropertyLevelAuthorizationTestCaseTest {

    @Mock
    private HttpClient httpClient;

    private BrokenObjectPropertyLevelAuthorizationTestCase testCase;

    // ── helpers ───────────────────────────────────────────────────────────────

    private static HttpResponse ok(String body) {
        return new HttpResponse(200, body, Map.of());
    }

    private static HttpResponse unauthorized() {
        return new HttpResponse(401, "{\"error\":\"unauthorized\"}", Map.of());
    }

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        testCase = new BrokenObjectPropertyLevelAuthorizationTestCase();
    }

    // ── metadata ──────────────────────────────────────────────────────────────

    @Test
    @DisplayName("getId / getName / getDescription return expected values")
    void metadata() {
        assertEquals("ASTF-API3-2023", testCase.getId());
        assertEquals("Broken Object Property Level Authorization", testCase.getName());
        assertFalse(testCase.getDescription().isBlank());
    }

    // ── excessive data exposure (GET) ────────────────────────────────────────

    /**
     * A GET response containing the field {@code "password"} should trigger an
     * Excessive Data Exposure finding at HIGH severity.
     */
    @Test
    @DisplayName("Flags response exposing sensitive field 'password'")
    void detectsSensitiveFieldInResponse() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/users/1", "GET");

        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(ok("{\"id\":1,\"name\":\"Alice\",\"password\":\"s3cr3t\"}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertFalse(findings.isEmpty(), "Should detect exposed sensitive field");
        Finding f = findings.get(0);
        assertEquals("Excessive Data Exposure - Sensitive Fields in Response", f.getTitle());
        assertEquals(Severity.HIGH, f.getSeverity());
        assertTrue(f.getEvidence().contains("password"),
                "Evidence should name the exposed field");
    }

    /**
     * A GET response containing no sensitive fields should not produce any excessive-data-exposure finding.
     */
    @Test
    @DisplayName("No finding when GET response contains no sensitive fields")
    void noFindingForCleanResponse() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/users/1", "GET");

        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(ok("{\"id\":1,\"name\":\"Alice\",\"email\":\"a@example.com\"}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.isEmpty(), "Clean response should produce no findings");
    }

    /**
     * Non-GET endpoints should not trigger the excessive-data-exposure check.
     */
    @Test
    @DisplayName("Skips excessive-data-exposure check for non-GET endpoints")
    void skipsExcessiveDataCheckForNonGet() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/users", "POST");

        // Even if the response body contained a sensitive field, the check is skipped for POST
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok("{\"id\":2,\"password\":\"oops\"}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        // Only mass-assignment findings would apply here; excessive data exposure should be absent
        assertFalse(findings.stream().anyMatch(
                        f -> f.getTitle().contains("Excessive Data Exposure")),
                "POST endpoint should not trigger Excessive Data Exposure check");
    }

    // ── mass assignment (POST / PUT / PATCH) ─────────────────────────────────

    /**
     * When a POST body with {@code isAdmin:true} is reflected in the response, a mass-assignment
     * finding at HIGH severity should be raised.
     */
    @Test
    @DisplayName("Flags mass-assignment privilege escalation via POST")
    void detectsMassAssignmentOnPost() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/users", "POST");

        // Server echoes back the payload including the isAdmin field → privilege accepted
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok("{\"id\":3,\"name\":\"Bob\",\"isAdmin\":true,\"role\":\"admin\"}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(
                        f -> "Mass Assignment - Privilege Escalation via Object Properties".equals(f.getTitle())),
                "Should detect mass-assignment via POST");

        findings.stream()
                .filter(f -> f.getTitle().contains("Mass Assignment"))
                .findFirst()
                .ifPresent(f -> assertEquals(Severity.HIGH, f.getSeverity()));
    }

    /**
     * When the server accepts the POST body but does not reflect the privileged properties and a
     * follow-up read also does not show them, no HIGH finding is raised. An INFO notes that the
     * write succeeded but could not be confirmed (never-skip).
     */
    @Test
    @DisplayName("No HIGH mass-assignment finding when privileged properties are not reflected or stored")
    void noMassAssignmentWhenPropertiesNotReflected() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/users", "POST");
        endpoint.setBaseUrl("https://api.example.com");

        // Server returns 200 but does NOT echo back isAdmin or role
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok("{\"id\":4,\"name\":\"Carol\",\"email\":\"c@example.com\"}"));
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(ok("{\"id\":4,\"name\":\"Carol\",\"email\":\"c@example.com\"}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertFalse(findings.stream().anyMatch(
                        f -> f.getTitle().contains("Mass Assignment") && f.getSeverity() == Severity.HIGH),
                "Should not raise HIGH when privileged fields are not reflected or stored");
        assertTrue(findings.stream().anyMatch(
                        f -> f.getTitle().contains("Could Not Be Read Back") && f.getSeverity() == Severity.INFO),
                "INFO should note the unconfirmed write");
    }

    /**
     * A server that sanitizes the field and echoes back the safe value (e.g. "isAdmin":false)
     * should NOT get a HIGH — the key being present is not evidence of privilege escalation,
     * only the privileged VALUE being reflected or stored is.
     */
    @Test
    @DisplayName("No HIGH mass-assignment finding when the key is present but sanitized to a safe value")
    void noMassAssignmentWhenValueIsSanitized() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/users", "POST");
        endpoint.setBaseUrl("https://api.example.com");

        // Server echoes the field name back but with the safe/sanitized value, not the submitted one
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok("{\"id\":5,\"name\":\"Dave\",\"isAdmin\":false,\"role\":\"user\"}"));
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(ok("{\"id\":5,\"name\":\"Dave\",\"isAdmin\":false,\"role\":\"user\"}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertFalse(findings.stream().anyMatch(
                        f -> f.getTitle().contains("Mass Assignment") && f.getSeverity() == Severity.HIGH),
                "Should not raise HIGH when the privileged value was sanitized");
    }

    /**
     * GET endpoints should be skipped by the mass-assignment check (only POST/PUT/PATCH apply).
     */
    @Test
    @DisplayName("GET endpoints are not tested for mass assignment")
    void skipsMassAssignmentForGet() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/users", "GET");

        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(ok("{\"id\":1,\"name\":\"Alice\"}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertFalse(findings.stream().anyMatch(
                        f -> f.getTitle().contains("Mass Assignment")),
                "GET endpoint should not trigger mass-assignment test");
    }
    @Test
    @DisplayName("Privileged keys are merged into the discovered request body fields")
    void mergesPrivilegedKeysWithDiscoveredBody() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/users/v1/register", "POST", "application/json",
                "{\"username\":\"alice\",\"password\":\"s3cret\",\"email\":\"a@b.c\"}", true);

        ArgumentCaptor<String> bodyCaptor = ArgumentCaptor.forClass(String.class);
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), bodyCaptor.capture()))
                .thenReturn(ok("{\"id\":1,\"username\":\"alice\"}"));

        testCase.execute(endpoint, httpClient);

        assertFalse(bodyCaptor.getAllValues().isEmpty());
        String firstBody = bodyCaptor.getAllValues().get(0);
        assertTrue(firstBody.contains("\"username\""), "discovered username must be kept: " + firstBody);
        assertTrue(firstBody.contains("\"password\""), "discovered password must be kept: " + firstBody);
        assertTrue(firstBody.contains("\"email\""), "discovered email must be kept: " + firstBody);
        assertTrue(firstBody.contains("\"isAdmin\"") || firstBody.contains("\"admin\""),
                "privileged key must be merged in: " + firstBody);
    }

    @Test
    @DisplayName("Filler body with unique non-weak values is used when no request body is known")
    void usesFillerBodyWhenNoneDiscovered() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/users/v1/register", "POST");

        ArgumentCaptor<String> bodyCaptor = ArgumentCaptor.forClass(String.class);
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), bodyCaptor.capture()))
                .thenReturn(ok("{\"id\":1}"));

        testCase.execute(endpoint, httpClient);

        assertFalse(bodyCaptor.getAllValues().isEmpty());
        String firstBody = bodyCaptor.getAllValues().get(0);
        assertTrue(firstBody.contains("\"username\""), "filler must include username: " + firstBody);
        assertTrue(firstBody.contains("\"password\""), "filler must include password: " + firstBody);
        assertTrue(firstBody.contains("\"email\""), "filler must include email: " + firstBody);
        assertTrue(firstBody.contains("astf-"), "filler values must be unique astf-* values: " + firstBody);
        assertFalse(firstBody.contains("\"test\""), "filler must never use weak value test: " + firstBody);
        String password = new com.fasterxml.jackson.databind.ObjectMapper().readTree(firstBody).get("password").asText();
        assertTrue(password.matches("(?=.*[A-Z])(?=.*[a-z])(?=.*\\d)(?=.*[^A-Za-z0-9]).{12,}"),
                "filler password must pass common strength rules: " + password);
    }

    @Test
    @DisplayName("PUT and PATCH never get filler credentials, which would overwrite a real object")
    void doesNotSendFillerFieldsToExistingObjectsWithPutOrPatch() throws IOException {
        // PUT /accounts/{name}/password with a made-up "password" would genuinely change that
        // account's password if the server accepts it. Only a POST that creates an object may be
        // completed with filler; an update method without a discovered body keeps privileged keys only.
        ArgumentCaptor<String> putBodies = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> patchBodies = ArgumentCaptor.forClass(String.class);
        when(httpClient.putWithStatus(anyString(), anyMap(), anyString(), putBodies.capture()))
                .thenReturn(new HttpResponse(400, "{\"error\":\"password is required\"}", Map.of()));
        when(httpClient.patchWithStatus(anyString(), anyMap(), anyString(), patchBodies.capture()))
                .thenReturn(new HttpResponse(400, "{\"error\":\"password is required\"}", Map.of()));

        testCase.execute(new EndpointInfo("/api/v1/accounts/name1/password", "PUT"), httpClient);
        testCase.execute(new EndpointInfo("/api/v1/accounts/name1", "PATCH"), httpClient);

        assertFalse(putBodies.getAllValues().isEmpty(), "the PUT probe must still run (never skipped)");
        assertFalse(patchBodies.getAllValues().isEmpty(), "the PATCH probe must still run (never skipped)");
        for (String body : putBodies.getAllValues()) {
            assertFalse(body.contains("\"password\"") || body.contains("\"username\"") || body.contains("astf-"),
                    "PUT must not carry filler fields: " + body);
        }
        for (String body : patchBodies.getAllValues()) {
            assertFalse(body.contains("\"password\"") || body.contains("\"username\"") || body.contains("astf-"),
                    "PATCH must not carry filler fields: " + body);
        }
    }

    @Test
    @DisplayName("A PUT with a discovered body still has the privileged keys merged into it")
    void putWithDiscoveredBodyStillMergesPrivilegedKeys() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/accounts/name1", "PUT", "application/json",
                "{\"nickname\":\"neo\"}", true);
        ArgumentCaptor<String> bodies = ArgumentCaptor.forClass(String.class);
        when(httpClient.putWithStatus(anyString(), anyMap(), anyString(), bodies.capture()))
                .thenReturn(ok("{\"id\":1}"));

        testCase.execute(endpoint, httpClient);

        String first = bodies.getAllValues().get(0);
        assertTrue(first.contains("\"nickname\":\"neo\""), "discovered field must be kept: " + first);
        assertTrue(first.contains("\"isAdmin\":true"), "privileged key must be merged in: " + first);
    }

    @Test
    @DisplayName("Detects mass assignment on an endpoint that requires username+password")
    void detectsWhenEndpointRequiresUsernameAndPassword() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/users/v1/register", "POST", "application/json",
                "{\"username\":\"alice\",\"password\":\"s3cret\",\"email\":\"a@b.c\"}", true);

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenAnswer(inv -> {
                    String body = inv.getArgument(3);
                    // Echo isAdmin only when required fields are present — models a register
                    // endpoint that 400s on privileged-only payloads.
                    if (body.contains("\"username\"") && body.contains("\"password\"")
                            && body.contains("\"isAdmin\":true")) {
                        return ok("{\"id\":9,\"username\":\"alice\",\"isAdmin\":true}");
                    }
                    if (!body.contains("\"username\"") || !body.contains("\"password\"")) {
                        return new HttpResponse(400, "{\"error\":\"username and password required\"}", Map.of());
                    }
                    return ok("{\"id\":9,\"username\":\"alice\",\"isAdmin\":false}");
                });

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(
                        f -> "Mass Assignment - Privilege Escalation via Object Properties".equals(f.getTitle())),
                "Should detect mass assignment when required fields are preserved");
    }

    @Test
    @DisplayName("credit privileged field is present in mass-assignment payloads")
    void creditFieldIsProbed() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/users", "POST");

        ArgumentCaptor<String> bodyCaptor = ArgumentCaptor.forClass(String.class);
        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), bodyCaptor.capture()))
                .thenReturn(ok("{\"id\":1}"));

        testCase.execute(endpoint, httpClient);

        assertTrue(bodyCaptor.getAllValues().stream().anyMatch(b -> b.contains("\"credit\"")),
                "At least one payload must include credit as promised by the docs: " + bodyCaptor.getAllValues());
    }

    @Test
    @DisplayName("Write without echo + Location read-back showing privileged value is HIGH")
    void detectsViaLocationReadBack() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/users", "POST", "application/json",
                "{\"username\":\"alice\",\"password\":\"s3cret\"}", true);
        endpoint.setBaseUrl("https://api.example.com");

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(new HttpResponse(201, "{\"message\":\"created\"}",
                        Map.of("Location", List.of("https://api.example.com/api/v1/users/9"))));
        when(httpClient.getWithStatus(eq("https://api.example.com/api/v1/users/9"), anyMap()))
                .thenReturn(ok("{\"id\":9,\"username\":\"alice\",\"isAdmin\":true}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f ->
                        f.getTitle().contains("confirmed on read-back")
                                && f.getSeverity() == Severity.HIGH),
                "Expected HIGH confirmed on read-back, got: " + findings.stream().map(Finding::getTitle).toList());
    }

    @Test
    @DisplayName("Register write without echo + login/profile read-back showing admin is HIGH")
    void detectsViaLoginProfileReadBack() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/users/v1/register", "POST", "application/json",
                "{\"username\":\"alice\",\"password\":\"s3cret\",\"email\":\"a@b.c\"}", true);
        endpoint.setBaseUrl("https://api.example.com");

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenAnswer(inv -> {
                    String url = inv.getArgument(0);
                    String body = inv.getArgument(3);
                    // register: accept but do not echo privileges (VAmPI-shaped)
                    if (body.contains("\"username\"") && body.contains("\"password\"")) {
                        return ok("{\"message\":\"Successfully registered\"}");
                    }
                    return new HttpResponse(400, "{\"error\":\"bad\"}", Map.of());
                });
        when(httpClient.postWithStatusNoAuth(anyString(), anyString(), anyString()))
                .thenAnswer(inv -> {
                    String url = inv.getArgument(0);
                    if (url.contains("/login")) {
                        return ok("{\"auth_token\":\"tok-alice\"}");
                    }
                    return unauthorized();
                });
        when(httpClient.getWithStatusNoAuth(anyString(), anyMap()))
                .thenAnswer(inv -> {
                    String url = inv.getArgument(0);
                    Map<String, String> headers = inv.getArgument(1);
                    if (url.endsWith("/users/v1/alice")
                            && headers != null
                            && "Bearer tok-alice".equals(headers.get("Authorization"))) {
                        return ok("{\"username\":\"alice\",\"admin\":true}");
                    }
                    return unauthorized();
                });
        // A credentialed GET would return the scanner profile; the check must not use it.
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(ok("{\"username\":\"scanner\",\"admin\":true}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f ->
                        f.getTitle().contains("confirmed on read-back")
                                && f.getSeverity() == Severity.HIGH),
                "Expected HIGH via login+profile read-back, got: "
                        + findings.stream().map(Finding::getTitle).toList());
    }

    @Test
    @DisplayName("Successful write with no readable object yields INFO, not silence")
    void writeWithoutReadBackIsInfo() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/widgets", "POST", "application/json",
                "{\"name\":\"w\"}", true);
        endpoint.setBaseUrl("https://api.example.com");

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok("{\"message\":\"ok\"}"));
        when(httpClient.getWithStatus(anyString(), anyMap())).thenReturn(unauthorized());

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f ->
                        f.getTitle().contains("Could Not Be Read Back")
                                && f.getSeverity() == Severity.INFO),
                "Expected INFO when write succeeds but object cannot be read back, got: "
                        + findings.stream().map(Finding::getTitle).toList());
    }

    @Test
    @DisplayName("Existing echo-based detection still reports HIGH without needing read-back")
    void echoBasedDetectionStillWorks() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/api/v1/users", "POST", "application/json",
                "{\"username\":\"alice\",\"password\":\"s3cret\"}", true);

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok("{\"id\":1,\"username\":\"alice\",\"isAdmin\":true}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f ->
                        "Mass Assignment - Privilege Escalation via Object Properties".equals(f.getTitle())
                                && f.getSeverity() == Severity.HIGH));
    }

    @Test
    @DisplayName("Login without a token does not confirm via the scan credentials on /me")
    void loginFailureDoesNotConfirmViaScanToken() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/users/v1/register", "POST", "application/json",
                "{\"username\":\"alice\",\"password\":\"AlicePass1!\"}", true);
        endpoint.setBaseUrl("https://api.example.com");

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok("{\"message\":\"Successfully registered\"}"));
        when(httpClient.postWithStatusNoAuth(anyString(), anyString(), anyString()))
                .thenReturn(ok("{\"message\":\"ok\"}")); // success but no token field
        // If profile GETs were wrongly sent with the scan identity, they would confirm.
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(ok("{\"username\":\"scanner\",\"admin\":true}"));
        when(httpClient.getWithStatusNoAuth(anyString(), anyMap()))
                .thenReturn(ok("{\"username\":\"scanner\",\"admin\":true}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f ->
                        f.getTitle().contains("confirmed on read-back")
                                && f.getSeverity() == Severity.HIGH),
                "Must not confirm from the scan identity's profile, got: "
                        + findings.stream().map(Finding::getTitle).toList());
    }

    @Test
    @DisplayName("Concurrent register probes keep each endpoint's credentials (no instance-field race)")
    void concurrentRegisterReadBackUsesOwnCredentials() throws Exception {
        // One shared test-case instance, two endpoints at once — the scanner's model.
        EndpointInfo alice = new EndpointInfo("/users/v1/register", "POST", "application/json",
                "{\"username\":\"alice\",\"password\":\"AlicePass1!\"}", true);
        alice.setBaseUrl("https://api.example.com");
        EndpointInfo bob = new EndpointInfo("/users/v1/register", "POST", "application/json",
                "{\"username\":\"bob\",\"password\":\"BobPass1!\"}", true);
        bob.setBaseUrl("https://api.example.com");

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok("{\"message\":\"Successfully registered\"}"));
        when(httpClient.postWithStatusNoAuth(anyString(), anyString(), anyString()))
                .thenAnswer(inv -> {
                    String url = inv.getArgument(0);
                    String body = inv.getArgument(2);
                    if (url.contains("/login")) {
                        if (body.contains("\"username\":\"alice\"") && body.contains("AlicePass1!")) {
                            return ok("{\"auth_token\":\"tok-alice\"}");
                        }
                        if (body.contains("\"username\":\"bob\"") && body.contains("BobPass1!")) {
                            return ok("{\"auth_token\":\"tok-bob\"}");
                        }
                        return unauthorized();
                    }
                    return unauthorized();
                });
        when(httpClient.getWithStatusNoAuth(anyString(), anyMap()))
                .thenAnswer(inv -> {
                    String url = inv.getArgument(0);
                    Map<String, String> headers = inv.getArgument(1);
                    String auth = headers == null ? null : headers.get("Authorization");
                    if (url.endsWith("/users/v1/alice") && "Bearer tok-alice".equals(auth)) {
                        return ok("{\"username\":\"alice\",\"admin\":true}");
                    }
                    if (url.endsWith("/users/v1/bob") && "Bearer tok-bob".equals(auth)) {
                        return ok("{\"username\":\"bob\",\"admin\":true}");
                    }
                    return unauthorized();
                });

        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<List<Finding>> fa = pool.submit(() -> testCase.execute(alice, httpClient));
            Future<List<Finding>> fb = pool.submit(() -> testCase.execute(bob, httpClient));
            List<Finding> aFindings = fa.get(10, TimeUnit.SECONDS);
            List<Finding> bFindings = fb.get(10, TimeUnit.SECONDS);

            assertTrue(aFindings.stream().anyMatch(f ->
                            f.getTitle().contains("confirmed on read-back")
                                    && f.getSeverity() == Severity.HIGH),
                    "Alice probe should confirm via its own credentials, got: "
                            + aFindings.stream().map(Finding::getTitle).toList());
            assertTrue(bFindings.stream().anyMatch(f ->
                            f.getTitle().contains("confirmed on read-back")
                                    && f.getSeverity() == Severity.HIGH),
                    "Bob probe should confirm via its own credentials, got: "
                            + bFindings.stream().map(Finding::getTitle).toList());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("Profile read-back uses the probe token only, not the scan API key or cookies")
    void profileReadBackUsesProbeTokenOnly() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/users/v1/register", "POST", "application/json",
                "{\"username\":\"alice\",\"password\":\"s3cret\"}", true);
        endpoint.setBaseUrl("https://api.example.com");

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok("{\"message\":\"Successfully registered\"}"));
        when(httpClient.postWithStatusNoAuth(anyString(), anyString(), anyString()))
                .thenReturn(ok("{\"auth_token\":\"tok-alice\"}"));
        when(httpClient.getWithStatus(anyString(), anyMap()))
                .thenReturn(ok("{\"username\":\"scanner\",\"admin\":true}"));
        when(httpClient.getWithStatusNoAuth(anyString(), anyMap()))
                .thenAnswer(inv -> {
                    Map<String, String> headers = inv.getArgument(1);
                    if (headers != null && "Bearer tok-alice".equals(headers.get("Authorization"))) {
                        return ok("{\"username\":\"alice\",\"admin\":true}");
                    }
                    return unauthorized();
                });

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().anyMatch(f ->
                        f.getTitle().contains("confirmed on read-back")
                                && f.getSeverity() == Severity.HIGH),
                "Expected HIGH from the probe identity's profile, got: "
                        + findings.stream().map(Finding::getTitle).toList());
        org.mockito.Mockito.verify(httpClient, org.mockito.Mockito.atLeastOnce())
                .getWithStatusNoAuth(anyString(), argThat(h -> h != null
                        && "Bearer tok-alice".equals(h.get("Authorization"))));
    }

    @Test
    @DisplayName("Short probe username does not match as a substring of another word")
    void shortUsernameDoesNotSubstringMatch() throws IOException {
        EndpointInfo endpoint = new EndpointInfo("/users/v1/register", "POST", "application/json",
                "{\"username\":\"test\",\"password\":\"s3cret\"}", true);
        endpoint.setBaseUrl("https://api.example.com");

        when(httpClient.postWithStatus(anyString(), anyMap(), anyString(), anyString()))
                .thenReturn(ok("{\"message\":\"Successfully registered\"}"));
        when(httpClient.postWithStatusNoAuth(anyString(), anyString(), anyString()))
                .thenReturn(ok("{\"auth_token\":\"tok-test\"}"));
        when(httpClient.getWithStatusNoAuth(anyString(), anyMap()))
                .thenReturn(ok("{\"username\":\"latest\",\"admin\":true,\"note\":\"attest\"}"));

        List<Finding> findings = testCase.execute(endpoint, httpClient);

        assertTrue(findings.stream().noneMatch(f ->
                        f.getTitle().contains("confirmed on read-back")
                                && f.getSeverity() == Severity.HIGH),
                "username 'test' must not match 'latest'/'attest', got: "
                        + findings.stream().map(Finding::getTitle).toList());
    }
}
