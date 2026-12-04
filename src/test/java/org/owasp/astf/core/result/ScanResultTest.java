package org.owasp.astf.core.result;

import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

@DisplayName("ScanResult")
class ScanResultTest {

    private static Finding finding(Severity severity) {
        return new Finding(UUID.randomUUID().toString(), "title", "description", severity,
                "ASTF-TEST", "GET /", "remediation");
    }

    @Test
    @DisplayName("countFindingsAtOrAbove counts the given severity and everything more severe")
    void countFindingsAtOrAbove() {
        ScanResult result = new ScanResult("https://api.example.com/", List.of(
                finding(Severity.CRITICAL), finding(Severity.HIGH), finding(Severity.MEDIUM),
                finding(Severity.MEDIUM), finding(Severity.LOW), finding(Severity.INFO)));

        assertEquals(1, result.countFindingsAtOrAbove(Severity.CRITICAL));
        assertEquals(2, result.countFindingsAtOrAbove(Severity.HIGH));
        assertEquals(4, result.countFindingsAtOrAbove(Severity.MEDIUM));
        assertEquals(5, result.countFindingsAtOrAbove(Severity.LOW));
        assertEquals(6, result.countFindingsAtOrAbove(Severity.INFO));
    }

    @Test
    @DisplayName("countFindingsAtOrAbove is 0 when every finding is less severe, or there are none")
    void countFindingsAtOrAboveNone() {
        ScanResult result = new ScanResult("https://api.example.com/", List.of(
                finding(Severity.LOW), finding(Severity.INFO)));

        assertEquals(0, result.countFindingsAtOrAbove(Severity.MEDIUM));
        assertEquals(0, new ScanResult("https://api.example.com/", List.of())
                .countFindingsAtOrAbove(Severity.INFO));
    }
}
