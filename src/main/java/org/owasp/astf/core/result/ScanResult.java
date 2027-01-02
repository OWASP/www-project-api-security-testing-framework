package org.owasp.astf.core.result;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Contains the complete results of a security scan.
 */
public class ScanResult {
    private final String targetUrl;
    private LocalDateTime scanStartTime;
    private LocalDateTime scanEndTime;
    private final List<Finding> findings;
    private final List<String> incompleteReasons = new ArrayList<>();

    public ScanResult(String targetUrl, List<Finding> findings) {
        this.targetUrl = targetUrl;
        this.findings = findings;
        this.scanStartTime = LocalDateTime.now().minusMinutes(1); // Placeholder
        this.scanEndTime = LocalDateTime.now(); // Placeholder
    }

    public String getTargetUrl() {
        return targetUrl;
    }

    public LocalDateTime getScanStartTime() {
        return scanStartTime;
    }

    public void setScanStartTime(LocalDateTime scanStartTime) {
        this.scanStartTime = scanStartTime;
    }

    public LocalDateTime getScanEndTime() {
        return scanEndTime;
    }

    public void setScanEndTime(LocalDateTime scanEndTime) {
        this.scanEndTime = scanEndTime;
    }

    /**
     * Records why part of the scan did not run, so an empty findings list is not read as a clean
     * target.
     */
    public void addIncompleteReason(String reason) {
        incompleteReasons.add(reason);
    }

    /** @return why the scan did not cover everything it set out to, empty when it did */
    public List<String> getIncompleteReasons() {
        return List.copyOf(incompleteReasons);
    }

    public boolean isComplete() {
        return incompleteReasons.isEmpty();
    }

    public List<Finding> getFindings() {
        return findings;
    }

    /**
     * Gets a summary of findings grouped by severity.
     *
     * @return A map of severity to count
     */
    public Map<Severity, Long> getSeveritySummary() {
        return findings.stream()
                .collect(Collectors.groupingBy(Finding::getSeverity, Collectors.counting()));
    }

    /**
     * Gets the total number of findings.
     *
     * @return The number of findings
     */
    public int getTotalFindingsCount() {
        return findings.size();
    }

    /**
     * Counts the findings whose severity is {@code minimum} or more severe.
     *
     * @param minimum The lowest severity to count; {@link Severity#INFO} counts every finding
     * @return The number of findings at or above {@code minimum}
     */
    public long countFindingsAtOrAbove(Severity minimum) {
        // Severity is declared from most to least severe, so "at or above" is a lower or equal ordinal.
        return findings.stream()
                .filter(finding -> finding.getSeverity().compareTo(minimum) <= 0)
                .count();
    }
}