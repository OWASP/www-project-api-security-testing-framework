package org.owasp.astf.reporting;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.ScanResult;
import org.owasp.astf.core.result.Severity;
import org.w3c.dom.Document;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

@DisplayName("XML Report Generator Tests")
class XmlReportGeneratorTest {

    @Test
    @DisplayName("Should stay parseable when evidence has characters XML does not allow")
    void testInvalidXmlCharactersAreReplaced() throws Exception {
        assertEquals("a\uFFFDb\uFFFDc\uFFFDd\uFFFDe", evidenceAfterRoundTrip("a\0b\u001Bc\uFFFFd\uD83De"));
    }

    @Test
    @DisplayName("Should keep valid characters unchanged")
    void testValidCharactersAreKept() throws Exception {
        String evidence = "<a href=\"x\">Tom & 'Jerry'</a>\tline\n\u017Dlu\u0165 \uD83D\uDE80";
        assertEquals(evidence, evidenceAfterRoundTrip(evidence));
    }

    private static String evidenceAfterRoundTrip(String evidence) throws Exception {
        Finding finding = new Finding("id-1", "Title", "Description", Severity.HIGH,
                "ASTF-API10-2023", "GET /api/data", "Fix it.");
        finding.setEvidence(evidence);

        String xml = new XmlReportGenerator().generate(new ScanResult("https://api.example.com", List.of(finding)));
        Document document = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        return document.getElementsByTagName("evidence").item(0).getTextContent();
    }
}
