package org.owasp.astf.cli;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.EndpointInfo;
import org.owasp.astf.core.Scanner;
import org.owasp.astf.core.VersionInfo;
import org.owasp.astf.core.config.ConfigLoader;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.evidence.EvidenceLog;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.ScanResult;
import org.owasp.astf.core.result.Severity;
import org.owasp.astf.reporting.ReportGenerator;
import org.owasp.astf.reporting.ReportGeneratorFactory;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Main CLI entry point for the OWASP API Security Testing Framework.
 *
 * <pre>
 * Usage: astf [OPTIONS]
 *
 * Options:
 *   -u, --url              Target API base URL (required)
 *   -c, --config           Path to configuration file (YAML/JSON/properties)
 *   -o, --output           Output file path
 *   --evidence-log         Record every HTTP request and response to a JSON Lines file
 *   --evidence-har         Record every HTTP request and response to a HAR file
 *   --evidence-include-secrets  Do not redact secrets in the evidence files
 *   -f, --format           Output format: JSON (default), XML, HTML, SARIF
 *   -t, --threads          Number of concurrent threads (default: 10)
 *   --token                Bearer token for authentication
 *   --api-key              API key for authentication
 *   --api-key-header       Header name for API key (default: X-API-Key)
 *   --username             Basic auth username
 *   --password             Basic auth password
 *   --header               Additional headers in Key:Value format (repeatable)
 *   --proxy                Proxy URL (e.g., http://proxy:8080)
 *   --endpoints-file       Path to a file containing endpoints to test (one per line: METHOD /path)
 *   --no-discovery         Disable automatic endpoint discovery
 *   --allow-destructive    Allow authorization checks to send PUT/PATCH/DELETE/POST to the scanned objects
 *   --test-cases           Comma-separated list of test case IDs to run
 *   --exclude-tests        Comma-separated list of test case IDs to skip
 *   --timeout              Scan timeout in minutes (default: 30)
 *   --fail-on              Lowest finding severity that makes the scan exit 1 (default: INFO, any finding)
 *   --verbose, -v          Enable verbose output
 *   --version, -V          Print version and exit
 *   --help, -h             Show help
 *
 * Exit codes:
 *   0  No finding at or above the --fail-on severity
 *   1  At least one finding at or above the --fail-on severity
 *   2  Configuration or scan error, or an incomplete scan with no such finding
 *
 * Endpoint input precedence (highest to lowest):
 *   1. --endpoints-file (CLI flag)
 *   2. endpoints (inline YAML block in config file)
 *   3. endpointsFile (YAML config key)
 *   4. Automatic discovery
 *   5. Fallback hardcoded endpoints
 * </pre>
 */
@Command(
        name = "astf",
        mixinStandardHelpOptions = true,
        versionProvider = ASTFCli.VersionProvider.class,
        description = "Scans API endpoints for OWASP API Security Top 10 vulnerabilities."
)
public class ASTFCli implements Callable<Integer> {
    private static final Logger logger = LogManager.getLogger(ASTFCli.class);

    /**
     * Supplies {@code --version} output from {@link VersionInfo} instead of a literal string —
     * an {@code @Command} annotation attribute must be a compile-time constant, so a static
     * version string was exactly the kind of thing that silently went stale at every release.
     */
    static class VersionProvider implements CommandLine.IVersionProvider {
        @Override
        public String[] getVersion() {
            return new String[] { "OWASP API Security Testing Framework v" + VersionInfo.getVersion() };
        }
    }

    @Option(names = {"-u", "--url"}, description = "Target API base URL")
    private String targetUrl;

    @Option(names = {"-c", "--config"}, description = "Path to configuration file (YAML/JSON/properties)")
    private String configFile;

    @Option(names = {"-o", "--output"}, description = "Output file path for the scan report")
    private String outputFile;

    @Option(names = {"--evidence-log"}, paramLabel = "<file>",
            description = "Record every HTTP request the scan sends, and the response, to this file as " +
                          "JSON Lines (one exchange per line, tagged with the check that sent it). " +
                          "Secrets are redacted and bodies are cut at 64 KB. A file already at the path " +
                          "is replaced.")
    private String evidenceLogFile;

    @Option(names = {"--evidence-har"}, paramLabel = "<file>",
            description = "Record the same exchanges to this file as HAR 1.2, which OWASP ZAP and " +
                          "browser developer tools can open. Complete when the scan ends. A file already " +
                          "at the path is replaced.")
    private String evidenceHarFile;

    @Option(names = {"--evidence-include-secrets"}, description = "Write credentials, cookies and " +
            "token-like values to the evidence files unredacted. The files are then as sensitive as " +
            "the credentials; use only for debugging against test accounts.")
    private boolean evidenceIncludeSecrets;

    @Option(names = {"-f", "--format"},
            description = "Output format: JSON (default), XML, HTML, SARIF")
    private String format;  // null when not explicitly supplied — YAML outputFormat takes precedence

    @Option(names = {"-t", "--threads"}, description = "Number of concurrent threads (default: 10)")
    private Integer threads;

    @Option(names = {"--token"}, description = "Bearer token for authentication")
    private String bearerToken;

    @Option(names = {"--secondary-token"}, description = "Bearer token for a second, distinct " +
            "authenticated user — enables cross-user authorization (BOLA) testing by checking " +
            "whether this identity can access objects belonging to the primary --token identity")
    private String secondaryBearerToken;

    @Option(names = {"--admin-token"}, description = "Bearer token for an administrator identity — " +
            "enables role-matrix function-level authorization (BFLA) testing by checking whether " +
            "admin-only GET endpoints are also readable by the --token identity or anonymously")
    private String adminToken;

    @Option(names = {"--api-key"}, description = "API key for authentication")
    private String apiKey;

    @Option(names = {"--api-key-header"}, description = "Header name for API key (default: X-API-Key)")
    private String apiKeyHeader;

    @Option(names = {"--username"}, description = "Basic auth username")
    private String username;

    @Option(names = {"--password"}, description = "Basic auth password")
    private String password;

    @Option(names = {"--client-cert"}, description = "Path to a PKCS12 (.p12/.pfx) keystore " +
            "containing a client certificate to present for mutual TLS (mTLS)")
    private String clientCertPath;

    @Option(names = {"--client-cert-password"}, description = "Password for --client-cert")
    private String clientCertPassword;

    @Option(names = {"--invalid-client-cert"}, description = "Path to a PKCS12 (.p12/.pfx) " +
            "keystore containing a deliberately invalid/untrusted client certificate, used " +
            "alongside --client-cert to test whether the server actually validates client " +
            "certificates rather than accepting any presented certificate")
    private String invalidClientCertPath;

    @Option(names = {"--invalid-client-cert-password"}, description = "Password for --invalid-client-cert")
    private String invalidClientCertPassword;

    @Option(names = {"--header"}, description = "Additional header in Key:Value format (repeatable)")
    private List<String> headers;

    @Option(names = {"--proxy"}, description = "Proxy URL (e.g., http://proxy:8080)")
    private String proxyUrl;

    @Option(names = {"--endpoints-file"},
            description = "Path to a file of endpoints to test, one per line (format: METHOD /path). " +
                          "Skips automatic discovery. Lines starting with # are ignored.")
    private String endpointsFile;

    @Option(names = {"--openapi"},
            description = "OpenAPI/Swagger specification to take endpoints from, instead of searching " +
                          "the target for one: an http(s) URL or a local file (JSON or YAML). A URL " +
                          "on another host is fetched without credentials unless the host is in " +
                          "scopeHosts. Ignored when --endpoints-file is given.")
    private String openApiSpec;

    @Option(names = {"--no-discovery"}, description = "Disable automatic endpoint discovery")
    private boolean noDiscovery;
    @Option(names = {"--allow-destructive"}, description = "Allow authorization checks to send " +
            "state-changing requests (PUT, PATCH, DELETE, POST) to the objects being scanned. Only use " +
            "against test accounts whose data may be modified or deleted. Without it, cross-user BOLA " +
            "checks on write endpoints use a read-only GET and list what was held back.")
    private boolean allowDestructive;

    @Option(names = {"--test-cases"}, description = "Comma-separated list of test case IDs to run")
    private String enabledTestCases;

    @Option(names = {"--exclude-tests"}, description = "Comma-separated list of test case IDs to skip")
    private String disabledTestCases;

    @Option(names = {"--timeout"}, description = "Scan timeout in minutes (default: 30)")
    private Integer timeoutMinutes;

    @Option(names = {"--fail-on"}, paramLabel = "<severity>",
            description = "Lowest finding severity that makes the scan exit 1: CRITICAL, HIGH, MEDIUM, " +
                          "LOW or INFO (default: INFO, any finding). Findings below it are still " +
                          "reported but the scan exits 0.")
    private String failOn;

    @Option(names = {"-v", "--verbose"}, description = "Enable verbose output")
    private boolean verbose;

    public static void main(String[] args) {
        int exitCode = new CommandLine(new ASTFCli()).execute(args);
        System.exit(exitCode);
    }

    @Override
    public Integer call() {
        try {
            printBanner();
            ScanConfig config = buildConfig();
            validateConfig(config);

            System.out.println("Target: " + config.getTargetUrl());
            System.out.println("Format: " + config.getOutputFormat());
            System.out.println("Threads: " + config.getThreads());
            System.out.println();

            EvidenceLog evidenceLog;
            try {
                evidenceLog = EvidenceLog.open(config);
            } catch (IOException e) {
                throw new IllegalArgumentException("Cannot create the evidence file: " + e.getMessage(), e);
            }
            ScanResult result;
            // Closed before the report is written, so the evidence files are complete even if that fails.
            try (evidenceLog) {
                Scanner scanner = new Scanner(config, evidenceLog);
                result = scanner.scan();
            }

            printResults(result, config);
            writeReport(result, config);
            printEvidenceFiles(config, evidenceLog);

            // Exit code: 0 = nothing at or above --fail-on, 1 = at least one finding at or above it, 2 = error.
            // An incomplete scan must not exit 0: "nothing found" is only true of what was tested.
            if (result.countFindingsAtOrAbove(config.getFailOnSeverity()) > 0) {
                return 1;
            }
            return result.isComplete() ? 0 : 2;

        } catch (IllegalArgumentException e) {
            System.err.println("Configuration error: " + e.getMessage());
            return 2;
        } catch (Exception e) {
            logger.error("Scan failed: {}", e.getMessage(), e);
            System.err.println("Scan failed: " + e.getMessage());
            return 2;
        }
    }

    private ScanConfig buildConfig() throws IOException {
        ScanConfig config;

        // Start from a file-based config if provided, otherwise use defaults
        if (configFile != null) {
            config = new ConfigLoader().loadFromFile(configFile);
        } else {
            config = new ScanConfig();
        }

        // CLI options override file-based config
        if (targetUrl != null) config.setTargetUrl(targetUrl);
        if (outputFile != null) config.setOutputFile(outputFile);
        if (evidenceLogFile != null && !evidenceLogFile.isBlank()) config.setEvidenceLogFile(evidenceLogFile.trim());
        if (evidenceHarFile != null && !evidenceHarFile.isBlank()) config.setEvidenceHarFile(evidenceHarFile.trim());
        if (evidenceIncludeSecrets) config.setEvidenceIncludeSecrets(true);
        if (threads != null) config.setThreads(threads);
        if (timeoutMinutes != null) config.setTimeoutMinutes(timeoutMinutes);
        if (verbose) config.setVerbose(true);
        if (noDiscovery) config.setDiscoveryEnabled(false);
        if (openApiSpec != null && !openApiSpec.isBlank()) config.setOpenApiSpec(openApiSpec.trim());
        if (allowDestructive) config.setAllowDestructive(true);
        if (failOn != null) config.setFailOnSeverity(ScanConfig.parseFailOnSeverity(failOn));

        // Output format — precedence: CLI -f > YAML outputFormat > default JSON
        if (format != null) {
            try {
                config.setOutputFormat(ScanConfig.OutputFormat.valueOf(format.toUpperCase()));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid output format: " + format +
                        ". Supported: JSON, XML, HTML, SARIF");
            }
        } else if (config.getOutputFormat() == null) {
            // Neither CLI nor YAML specified a format — fall back to JSON
            config.setOutputFormat(ScanConfig.OutputFormat.JSON);
        }
        // else: YAML outputFormat is already set — leave it untouched

        // Authentication
        if (bearerToken != null) config.setBearerToken(bearerToken);
        if (secondaryBearerToken != null) config.setSecondaryBearerToken(secondaryBearerToken);
        if (adminToken != null) config.setAdminToken(adminToken);
        if (clientCertPath != null) config.setClientCertPath(clientCertPath);
        if (clientCertPassword != null) config.setClientCertPassword(clientCertPassword);
        if (invalidClientCertPath != null) config.setInvalidClientCertPath(invalidClientCertPath);
        if (invalidClientCertPassword != null) config.setInvalidClientCertPassword(invalidClientCertPassword);
        if (apiKey != null) config.setApiKey(apiKey);
        if (apiKeyHeader != null) config.setApiKeyHeader(apiKeyHeader);
        if (username != null) config.setBasicAuthUsername(username);
        if (password != null) config.setBasicAuthPassword(password);

        // Custom headers
        if (headers != null) {
            for (String header : headers) {
                int colon = header.indexOf(':');
                if (colon > 0) {
                    config.addHeader(header.substring(0, colon).trim(),
                            header.substring(colon + 1).trim());
                } else {
                    System.err.println("Warning: skipping invalid header (expected Key:Value): " + header);
                }
            }
        }

        // Proxy
        if (proxyUrl != null) {
            parseProxyUrl(proxyUrl, config);
        }

        // Test case selection
        if (enabledTestCases != null) {
            config.setEnabledTestCaseIds(List.of(enabledTestCases.split(",\\s*")));
        }
        if (disabledTestCases != null) {
            config.setDisabledTestCaseIds(List.of(disabledTestCases.split(",\\s*")));
        }

        // Endpoint input — CLI --endpoints-file takes highest precedence (REQ-001, REQ-006)
        // Lower-precedence sources (inline endpoints, endpointsFile YAML key) are resolved
        // during config file parsing in ConfigLoader.parseJsonConfig().
        if (endpointsFile != null) {
            ConfigLoader loader = new ConfigLoader();
            List<EndpointInfo> manualEndpoints = loader.loadEndpointsFromFile(endpointsFile);
            config.setEndpoints(manualEndpoints);
            logger.info("Using {} user-provided endpoints from {} — skipping automatic discovery",
                    manualEndpoints.size(), endpointsFile);
            System.out.printf("Endpoints: %d loaded from %s (discovery skipped)%n",
                    manualEndpoints.size(), endpointsFile);
            if (config.getOpenApiSpec() != null) {
                logger.warn("--openapi {} is not used because --endpoints-file was given", config.getOpenApiSpec());
            }
        }

        // Add API key header if API key is configured but no header set yet
        if (config.getApiKey() != null && !config.getApiKey().isEmpty()) {
            String header = config.getApiKeyHeader() != null ? config.getApiKeyHeader() : "X-API-Key";
            config.addHeader(header, config.getApiKey());
        }

        return config;
    }

    private void validateConfig(ScanConfig config) {
        if (config.getTargetUrl() == null || config.getTargetUrl().isBlank()) {
            throw new IllegalArgumentException(
                    "Target URL is required. Provide --url or set targetUrl in config file.");
        }
        if (!config.getTargetUrl().startsWith("http://") && !config.getTargetUrl().startsWith("https://")) {
            throw new IllegalArgumentException(
                    "Target URL must start with http:// or https://");
        }
        // Each output file is written separately; two of them on one path would overwrite each other.
        String evidenceLog = config.getEvidenceLogFile();
        String evidenceHar = config.getEvidenceHarFile();
        String report = config.getOutputFile();
        if (samePath(evidenceLog, evidenceHar) || samePath(evidenceLog, report) || samePath(evidenceHar, report)) {
            throw new IllegalArgumentException(
                    "The report, --evidence-log and --evidence-har files must be different files");
        }
        if (config.isEvidenceIncludeSecrets() && !EvidenceLog.isRequested(config)) {
            System.err.println("Warning: --evidence-include-secrets has no effect without --evidence-log or --evidence-har");
        }
    }

    private static boolean samePath(String a, String b) {
        if (a == null || b == null || a.isBlank() || b.isBlank()) {
            return false;
        }
        return Path.of(a).toAbsolutePath().normalize().equals(Path.of(b).toAbsolutePath().normalize());
    }

    private void parseProxyUrl(String proxyUrl, ScanConfig config) {
        try {
            // Support formats: http://host:port or http://user:pass@host:port
            String url = proxyUrl.replaceFirst("^https?://", "");
            if (url.contains("@")) {
                String[] credAndHost = url.split("@", 2);
                String[] creds = credAndHost[0].split(":", 2);
                config.setProxyUsername(creds[0]);
                if (creds.length > 1) config.setProxyPassword(creds[1]);
                url = credAndHost[1];
            }
            String[] hostPort = url.split(":", 2);
            config.setProxyHost(hostPort[0]);
            if (hostPort.length > 1) config.setProxyPort(Integer.parseInt(hostPort[1]));
        } catch (Exception e) {
            System.err.println("Warning: could not parse proxy URL: " + proxyUrl);
        }
    }

    private void printResults(ScanResult result, ScanConfig config) {
        System.out.println("=".repeat(60));
        System.out.println(result.isComplete() ? "SCAN COMPLETE" : "SCAN INCOMPLETE");
        System.out.println("=".repeat(60));
        System.out.printf("Target:          %s%n", result.getTargetUrl());
        System.out.printf("Total Findings:  %d%n", result.getTotalFindingsCount());

        for (String reason : result.getIncompleteReasons()) {
            System.err.println("Scan incomplete: " + reason);
        }

        Map<Severity, Long> summary = result.getSeveritySummary();
        System.out.println();
        System.out.println("Severity Breakdown:");
        System.out.printf("  CRITICAL: %d%n", summary.getOrDefault(Severity.CRITICAL, 0L));
        System.out.printf("  HIGH:     %d%n", summary.getOrDefault(Severity.HIGH, 0L));
        System.out.printf("  MEDIUM:   %d%n", summary.getOrDefault(Severity.MEDIUM, 0L));
        System.out.printf("  LOW:      %d%n", summary.getOrDefault(Severity.LOW, 0L));
        System.out.printf("  INFO:     %d%n", summary.getOrDefault(Severity.INFO, 0L));

        Severity failOnSeverity = config.getFailOnSeverity();
        if (failOnSeverity != Severity.INFO) {
            System.out.println();
            System.out.printf("Findings at or above %s (--fail-on): %d%n",
                    failOnSeverity, result.countFindingsAtOrAbove(failOnSeverity));
        }

        if (verbose && !result.getFindings().isEmpty()) {
            System.out.println();
            System.out.println("Findings:");
            System.out.println("-".repeat(60));
            for (Finding f : result.getFindings()) {
                System.out.printf("[%s] %s%n", f.getSeverity(), f.getTitle());
                System.out.printf("  Endpoint:    %s%n", f.getEndpoint());
                System.out.printf("  Test Case:   %s%n", f.getTestCaseId());
                System.out.printf("  Description: %s%n", f.getDescription().trim());
                if (f.getEvidence() != null) {
                    System.out.printf("  Evidence:    %s%n", f.getEvidence());
                }
                System.out.printf("  Remediation: %s%n", f.getRemediation().trim());
                System.out.println();
            }
        }
        System.out.println("=".repeat(60));
    }

    private void writeReport(ScanResult result, ScanConfig config) throws IOException {
        ReportGenerator generator = ReportGeneratorFactory.create(config);
        String reportContent = generator.generate(result);

        if (config.getOutputFile() != null && !config.getOutputFile().isBlank()) {
            generator.generateToFile(result, config.getOutputFile());
            System.out.println("Report written to: " + config.getOutputFile());
        } else {
            // Print to stdout if no output file specified
            System.out.println(reportContent);
        }
    }

    private void printEvidenceFiles(ScanConfig config, EvidenceLog evidenceLog) {
        if (evidenceLog == null) {
            return;
        }
        String redaction = config.isEvidenceIncludeSecrets() ? "secrets NOT redacted" : "secrets redacted";
        if (config.getEvidenceLogFile() != null) {
            System.out.printf("Evidence log written to: %s (%d exchanges, %s)%n",
                    config.getEvidenceLogFile(), evidenceLog.getRecordedCount(), redaction);
        }
        if (config.getEvidenceHarFile() != null) {
            System.out.printf("Evidence HAR written to: %s (%d exchanges, %s)%n",
                    config.getEvidenceHarFile(), evidenceLog.getRecordedCount(), redaction);
        }
    }

    private void printBanner() {
        System.out.println();
        System.out.println("  ___  _       _ _____ _____");
        System.out.println(" / _ \\| |     | /  ___|_   _|   ______");
        System.out.println("/ /_\\ \\ |___  | \\ `--.  | |    |  ____|");
        System.out.println("|  _  | / __|  | |`--. \\ | |    | |__  ");
        System.out.println("| | | |  __/\\__/ /\\__/ / | |    |  __| ");
        System.out.println("\\_| |_/_\\___|\\___/\\____/  \\_/    |__|   ");
        System.out.println();
        System.out.println("  OWASP API Security Testing Framework v" + VersionInfo.getVersion());
        System.out.println("  https://owasp.org/www-project-api-security-testing-framework");
        System.out.println();
    }
}
