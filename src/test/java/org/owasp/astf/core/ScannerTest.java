package org.owasp.astf.core;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.ScanResult;
import org.owasp.astf.testcases.TestCase;
import org.owasp.astf.testcases.TestCaseRegistry;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@DisplayName("Scanner Tests")
class ScannerTest {

    private MockWebServer server;

    @BeforeEach
    void setUp() throws IOException {
        server = new MockWebServer();
        // Return 401 by default so test cases don't produce false findings
        server.setDispatcher(new Dispatcher() {
            @NotNull
            @Override
            public MockResponse dispatch(@NotNull RecordedRequest request) {
                return new MockResponse()
                        .setResponseCode(401)
                        .setBody("{\"error\":\"unauthorized\"}");
            }
        });
        server.start();
    }

    @AfterEach
    void tearDown() throws IOException {
        server.shutdown();
    }

    @Test
    @DisplayName("Should complete scan and return a non-null result")
    void testScanReturnsResult() {
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/users", "GET"));

        ScanResult result = new Scanner(config).scan();

        assertNotNull(result);
        assertNotNull(result.getTargetUrl());
        assertNotNull(result.getScanStartTime());
        assertNotNull(result.getScanEndTime());
    }

    @Test
    @DisplayName("Should record target URL in result")
    void testResultTargetUrl() {
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/users", "GET"));

        ScanResult result = new Scanner(config).scan();

        assertEquals(config.getTargetUrl(), result.getTargetUrl());
    }

    @Test
    @DisplayName("Should return zero findings when server rejects all requests")
    void testNoFindingsWhenServerRejectsAll() {
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/users", "GET"));
        // Run only the missing-auth test case to keep the test fast
        config.setEnabledTestCaseIds(List.of("ASTF-API2-2023"));

        ScanResult result = new Scanner(config).scan();

        assertEquals(0, result.getTotalFindingsCount(),
                "No findings expected when server returns 401 for every request");
    }

    @Test
    @DisplayName("Should return empty result when no endpoints are configured")
    void testEmptyResultWithNoEndpoints() {
        ScanConfig config = buildConfig();
        // discovery disabled and no explicit endpoints

        ScanResult result = new Scanner(config).scan();

        assertNotNull(result);
        assertEquals(0, result.getTotalFindingsCount());
        assertFalse(result.isComplete(), "a scan that tested nothing is not a clean one");
    }

    @Test
    @DisplayName("Should mark the scan incomplete when the target never answers")
    void testUnreachableTargetIsIncomplete() throws IOException {
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/users", "GET"));
        config.setEnabledTestCaseIds(List.of("ASTF-API8-2023"));
        server.shutdown();

        ScanResult result = new Scanner(config).scan();

        assertEquals(0, result.getTotalFindingsCount());
        assertEquals(1, result.getIncompleteReasons().size(), result.getIncompleteReasons().toString());
        assertTrue(result.getIncompleteReasons().get(0).contains("No request got a response"));
    }

    @Test
    @DisplayName("Should mark the scan incomplete when a check throws, including an Error")
    void testFailedCheckIsIncomplete() {
        TestCaseRegistry custom = new TestCaseRegistry() {
            @Override
            public List<TestCase> getEnabledTestCases(ScanConfig cfg) {
                return List.of(new FailingTestCase(new OutOfMemoryError("simulated")),
                        new FailingTestCase(new IllegalStateException("simulated")));
            }
        };
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/users", "GET"));

        ScanResult result = new Scanner(config, custom).scan();

        assertEquals(List.of("2 of 2 checks failed with an error; see astf-scan.log"),
                result.getIncompleteReasons());
    }

    private record FailingTestCase(Throwable failure) implements TestCase {
        @Override
        public String getId() {
            return "FAILING";
        }

        @Override
        public String getName() {
            return "FAILING";
        }

        @Override
        public String getDescription() {
            return "FAILING";
        }

        @Override
        public List<Finding> execute(EndpointInfo endpoint, HttpClient httpClient) {
            if (failure instanceof Error error) {
                throw error;
            }
            throw (RuntimeException) failure;
        }
    }

    @Test
    @DisplayName("Should scan multiple endpoints")
    void testMultipleEndpoints() {
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/users", "GET"));
        config.addEndpoint(new EndpointInfo("/api/products", "GET"));
        config.addEndpoint(new EndpointInfo("/api/orders", "GET"));
        config.setEnabledTestCaseIds(List.of("ASTF-API2-2023"));

        ScanResult result = new Scanner(config).scan();

        assertNotNull(result);
        assertNotNull(result.getScanStartTime());
        assertTrue(result.getScanEndTime().isAfter(result.getScanStartTime())
                || result.getScanEndTime().isEqual(result.getScanStartTime()));
    }

    @Test
    @DisplayName("Should respect disabled test case list")
    void testDisabledTestCases() {
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/users", "GET"));
        // Disable ALL test cases
        config.setDisabledTestCaseIds(List.of(
                "ASTF-API1-2023", "ASTF-API2-2023", "ASTF-API3-2023",
                "ASTF-API4-2023", "ASTF-API5-2023", "ASTF-API6-2023",
                "ASTF-API7-2023", "ASTF-API8-2023", "ASTF-API9-2023",
                "ASTF-API10-2023"));

        ScanResult result = new Scanner(config).scan();

        // With all test cases disabled the scan should still complete and return a result
        assertNotNull(result);
    }

    @Test
    @DisplayName("Should populate severity summary in results")
    void testSeveritySummary() {
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/users", "GET"));
        config.setEnabledTestCaseIds(List.of("ASTF-API2-2023"));

        ScanResult result = new Scanner(config).scan();

        assertNotNull(result.getSeveritySummary());
    }

    @Test
    @DisplayName("Should not exceed --threads worth of concurrent requests (regression)")
    void testConcurrencyIsBoundedByThreadsSetting() throws InterruptedException {
        int maxThreads = 2;
        AtomicInteger inFlight = new AtomicInteger(0);
        AtomicInteger maxObservedConcurrency = new AtomicInteger(0);

        // Every request pauses briefly so overlapping requests actually overlap in time,
        // and records the peak number of requests in flight at once.
        server.setDispatcher(new Dispatcher() {
            @NotNull
            @Override
            public MockResponse dispatch(@NotNull RecordedRequest request) throws InterruptedException {
                int current = inFlight.incrementAndGet();
                maxObservedConcurrency.updateAndGet(prev -> Math.max(prev, current));
                Thread.sleep(150);
                inFlight.decrementAndGet();
                return new MockResponse().setResponseCode(401).setBody("{\"error\":\"unauthorized\"}");
            }
        });

        ScanConfig config = buildConfig();
        config.setThreads(maxThreads);
        // Many endpoints so plenty of tasks are eligible to run concurrently if unbounded.
        for (int i = 0; i < 10; i++) {
            config.addEndpoint(new EndpointInfo("/api/resource" + i, "GET"));
        }
        config.setEnabledTestCaseIds(List.of("ASTF-API2-2023"));

        new Scanner(config).scan();

        assertTrue(maxObservedConcurrency.get() <= maxThreads,
                "Peak concurrent requests (" + maxObservedConcurrency.get() +
                        ") should never exceed the configured thread limit (" + maxThreads + ")");
        assertTrue(maxObservedConcurrency.get() > 1,
                "Test should actually exercise concurrency (not just happen to run serially)");
    }

    @Test
    @DisplayName("Should report tasks cut short by the timeout as abandoned, not completed (regression)")
    void testTimeoutAbandonedTasksAreNotCountedAsCompleted() {
        AtomicInteger finished = new AtomicInteger(0);
        TestCaseRegistry custom = new TestCaseRegistry() {
            @Override
            public List<TestCase> getEnabledTestCases(ScanConfig cfg) {
                return List.of(new SleepingTestCase("FAST", 0, finished),
                        new SleepingTestCase("SLOW", 30_000, finished));
            }
        };

        ScanConfig config = buildConfig();
        config.setThreads(2);
        for (int i = 0; i < 5; i++) {
            config.addEndpoint(new EndpointInfo("/api/resource" + i, "GET"));
        }

        Scanner scanner = new Scanner(config, custom);
        scanner.setTimeoutMillisForTesting(1500);
        ScanResult result = scanner.scan();

        int total = scanner.getTotalTasks();
        assertEquals(10, total);
        assertTrue(scanner.getAbandonedTasks() > 0, "Slow tasks must be reported as abandoned");
        assertEquals(finished.get(), scanner.getCompletedTasks(),
                "Completed must equal the tasks that actually finished");
        assertTrue(scanner.getCompletedTasks() < total, "Completed must not reach the total");
        assertEquals(total, scanner.getCompletedTasks() + scanner.getAbandonedTasks(),
                "Every task is either completed or abandoned");
        assertEquals(List.of(scanner.getAbandonedTasks() + " of 10 checks were cut short by the scan timeout (--timeout)"),
                result.getIncompleteReasons());
    }

    @Test
    @DisplayName("Should report zero abandoned tasks on a clean scan")
    void testCleanScanHasNoAbandonedTasks() {
        AtomicInteger finished = new AtomicInteger(0);
        TestCaseRegistry custom = new TestCaseRegistry() {
            @Override
            public List<TestCase> getEnabledTestCases(ScanConfig cfg) {
                return List.of(new SleepingTestCase("FAST", 0, finished));
            }
        };
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/a", "GET"));
        config.addEndpoint(new EndpointInfo("/api/b", "GET"));

        Scanner scanner = new Scanner(config, custom);
        assertTrue(scanner.scan().isComplete());

        assertEquals(2, scanner.getCompletedTasks());
        assertEquals(0, scanner.getAbandonedTasks());
    }

    private static class SleepingTestCase implements TestCase {
        private final String id;
        private final long sleepMillis;
        private final AtomicInteger finished;

        SleepingTestCase(String id, long sleepMillis, AtomicInteger finished) {
            this.id = id;
            this.sleepMillis = sleepMillis;
            this.finished = finished;
        }

        @Override
        public String getId() {
            return id;
        }

        @Override
        public String getName() {
            return id;
        }

        @Override
        public String getDescription() {
            return id;
        }

        @Override
        public List<Finding> execute(EndpointInfo endpoint, HttpClient httpClient) throws IOException {
            try {
                Thread.sleep(sleepMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted", e);
            }
            finished.incrementAndGet();
            return List.of();
        }
    }

    // -------------------------------------------------------------------------
    // Helper
    // -------------------------------------------------------------------------

    @Test
    @DisplayName("Should send a configured path with percent-escapes as written, not double-encoded")
    void testConfiguredPathKeepsPercentEscapes() {
        List<String> requestPaths = new CopyOnWriteArrayList<>();
        server.setDispatcher(new Dispatcher() {
            @NotNull
            @Override
            public MockResponse dispatch(@NotNull RecordedRequest request) {
                requestPaths.add(request.getPath());
                return new MockResponse()
                        .setResponseCode(401)
                        .setBody("{\"error\":\"unauthorized\"}");
            }
        });
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/users/a%40b.com", "GET"));

        new Scanner(config).scan();

        List<String> endpointPaths = requestPaths.stream()
                .filter(p -> p.startsWith("/api/users/"))
                .map(p -> p.split("\\?", 2)[0])
                .distinct()
                .toList();
        assertEquals(List.of("/api/users/a%40b.com"), endpointPaths,
                "The '%' of an existing escape must not be encoded again");
    }

    private ScanConfig buildConfig() {
        ScanConfig config = new ScanConfig();
        config.setTargetUrl(server.url("").toString());
        config.setDiscoveryEnabled(false);
        config.setTimeoutMinutes(1);
        return config;
    }

    @Test
    @DisplayName("A check that swallows the timeout's interrupt and returns normally is still cut short")
    void testCheckThatSwallowsInterruptIsAbandoned() {
        TestCase swallowing = mock(TestCase.class);
        when(swallowing.getId()).thenReturn("SWALLOW");
        try {
            when(swallowing.execute(any(), any())).thenAnswer(call -> {
                try {
                    Thread.sleep(30_000);
                } catch (InterruptedException e) {
                    // What a check does with the IOException of an interrupted request
                }
                return List.of();
            });
        } catch (IOException e) {
            throw new AssertionError(e);
        }
        TestCaseRegistry custom = new TestCaseRegistry() {
            @Override
            public List<TestCase> getEnabledTestCases(ScanConfig cfg) {
                return List.of(swallowing);
            }
        };
        ScanConfig config = buildConfig();
        config.addEndpoint(new EndpointInfo("/api/a", "GET"));

        Scanner scanner = new Scanner(config, custom);
        scanner.setTimeoutMillisForTesting(300);

        assertFalse(scanner.scan().isComplete());
        assertEquals(1, scanner.getAbandonedTasks());
    }
}
