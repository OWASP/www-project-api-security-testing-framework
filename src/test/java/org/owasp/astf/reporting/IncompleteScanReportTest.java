package org.owasp.astf.reporting;

import java.io.IOException;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.astf.core.result.ScanResult;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("Every report format says when a scan is incomplete")
class IncompleteScanReportTest {

    private static final String REASON = "No response from <target>";

    private static ScanResult result(boolean complete) {
        ScanResult result = new ScanResult("https://api.example.com", List.of());
        if (!complete) {
            result.addIncompleteReason(REASON);
        }
        return result;
    }

    @Test
    void json() throws IOException {
        JsonNode incomplete = new ObjectMapper().readTree(new JsonReportGenerator().generate(result(false)));
        assertFalse(incomplete.get("scanComplete").asBoolean());
        assertEquals(REASON, incomplete.get("incompleteReasons").get(0).asText());

        JsonNode complete = new ObjectMapper().readTree(new JsonReportGenerator().generate(result(true)));
        assertTrue(complete.get("scanComplete").asBoolean());
        assertFalse(complete.has("incompleteReasons"));
    }

    @Test
    void sarif() throws IOException {
        JsonNode incomplete = new ObjectMapper().readTree(new SarifReportGenerator().generate(result(false)))
                .at("/runs/0/invocations/0");
        assertFalse(incomplete.get("executionSuccessful").asBoolean());
        assertEquals(REASON, incomplete.at("/toolExecutionNotifications/0/message/text").asText());

        JsonNode complete = new ObjectMapper().readTree(new SarifReportGenerator().generate(result(true)))
                .at("/runs/0/invocations/0");
        assertTrue(complete.get("executionSuccessful").asBoolean());
    }

    @Test
    void html() throws IOException {
        String incomplete = new HtmlReportGenerator().generate(result(false));
        assertTrue(incomplete.contains("No response from &lt;target&gt;"));
        assertFalse(incomplete.contains("No security issues were detected"));

        assertTrue(new HtmlReportGenerator().generate(result(true)).contains("No security issues were detected"));
    }

    @Test
    void xml() throws IOException {
        String incomplete = new XmlReportGenerator().generate(result(false));
        assertTrue(incomplete.contains("<scanComplete>false</scanComplete>"));
        assertTrue(incomplete.contains("<incompleteReason>No response from &lt;target&gt;</incompleteReason>"));
    }
}
