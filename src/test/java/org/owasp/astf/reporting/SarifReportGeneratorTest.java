package org.owasp.astf.reporting;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.ScanResult;
import org.owasp.astf.core.result.Severity;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("SARIF Report Generator Tests")
class SarifReportGeneratorTest {

    private SarifReportGenerator generator;

    @BeforeEach
    void setUp() {
        generator = new SarifReportGenerator();
    }

    @Test
    @DisplayName("Should generate valid SARIF 2.1.0 structure")
    void testSarifStructure() throws IOException {
        ScanResult result = new ScanResult("https://api.example.com", List.of());
        String sarif = generator.generate(result);

        assertNotNull(sarif);
        assertTrue(sarif.contains("\"version\" : \"2.1.0\"") || sarif.contains("\"version\":\"2.1.0\""),
                "Should have SARIF version 2.1.0");
        assertTrue(sarif.contains("\"$schema\""), "Should have schema reference");
        assertTrue(sarif.contains("\"runs\""), "Should have runs array");
        assertTrue(sarif.contains("\"tool\""), "Should have tool section");
        assertTrue(sarif.contains("OWASP-ASTF"), "Should have tool name");
    }

    @Test
    @DisplayName("Should map CRITICAL severity to SARIF error level")
    void testSeverityMapping() throws IOException {
        Finding f = new Finding(UUID.randomUUID().toString(), "Critical Finding",
                "Description", Severity.CRITICAL, "ASTF-API1-2023",
                "GET /api/users", "Fix it.");

        ScanResult result = new ScanResult("https://api.example.com", List.of(f));
        String sarif = generator.generate(result);

        assertTrue(sarif.contains("\"error\""),
                "CRITICAL should map to SARIF 'error' level");
    }

    @Test
    @DisplayName("Should map MEDIUM severity to SARIF warning level")
    void testMediumSeverityMapping() throws IOException {
        Finding f = new Finding(UUID.randomUUID().toString(), "Medium Finding",
                "Description", Severity.MEDIUM, "ASTF-API4-2023",
                "GET /api/data", "Fix it.");

        ScanResult result = new ScanResult("https://api.example.com", List.of(f));
        String sarif = generator.generate(result);

        assertTrue(sarif.contains("\"warning\""),
                "MEDIUM should map to SARIF 'warning' level");
    }

    @Test
    @DisplayName("Should include rule definitions in driver")
    void testRuleDefinitions() throws IOException {
        Finding f = new Finding(UUID.randomUUID().toString(), "Test Finding",
                "Description", Severity.HIGH, "ASTF-API2-2023",
                "POST /api/login", "Fix it.");

        ScanResult result = new ScanResult("https://api.example.com", List.of(f));
        String sarif = generator.generate(result);

        assertTrue(sarif.contains("\"rules\""), "Should have rules section");
        assertTrue(sarif.contains("ASTF-API2-2023"), "Should reference test case ID");
    }

    @Test
    @DisplayName("Should produce valid SARIF for empty results")
    void testEmptyResults() throws IOException {
        ScanResult result = new ScanResult("https://api.example.com", List.of());
        String sarif = generator.generate(result);

        assertNotNull(sarif);
        assertTrue(sarif.contains("\"results\""), "Should have results section");
    }

    @Test
    @DisplayName("Should use the SARIF 2.1.0 shapes that GitHub code scanning validates")
    void testShapesAcceptedByCodeScanningUpload() throws IOException {
        Finding f = new Finding(UUID.randomUUID().toString(), "Test Finding",
                "Description", Severity.HIGH, "ASTF-API2-2023",
                "POST /api/login", "Fix it.");
        ScanResult result = new ScanResult("https://api.example.com", List.of(f));
        LocalDateTime start = LocalDateTime.of(2026, 12, 1, 14, 30, 5, 123_000_000);
        result.setScanStartTime(start);
        result.setScanEndTime(start.plusMinutes(2));

        JsonNode run = new ObjectMapper().readTree(generator.generate(result)).get("runs").get(0);

        JsonNode tags = run.at("/tool/driver/rules/0/properties/tags");
        assertTrue(tags.isArray(), "propertyBag.tags must be an array of strings");
        assertEquals(List.of("security", "owasp-api-top10"),
                List.of(tags.get(0).asText(), tags.get(1).asText()));

        JsonNode location = run.at("/results/0/locations/0");
        assertFalse(location.has("logicalLocation"), "location has no logicalLocation property");
        JsonNode logical = location.get("logicalLocations");
        assertTrue(logical != null && logical.isArray(), "logicalLocations must be an array");
        assertEquals("POST /api/login", logical.get(0).get("name").asText());

        JsonNode invocation = run.at("/invocations/0");
        assertEquals(start.atZone(ZoneId.systemDefault()).toInstant(),
                Instant.parse(invocation.get("startTimeUtc").asText()));
        assertEquals(start.plusMinutes(2).atZone(ZoneId.systemDefault()).toInstant(),
                Instant.parse(invocation.get("endTimeUtc").asText()));
    }
}
