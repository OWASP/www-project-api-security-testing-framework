package org.owasp.astf.core.evidence;

import java.io.IOException;
import java.nio.file.Path;

import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Writes one JSON object per exchange and line ({@code --evidence-log}). Each line is flushed as it
 * is written, so the file is usable while the scan runs and after an interrupted one.
 */
final class JsonLinesEvidenceWriter extends EvidenceWriter {

    JsonLinesEvidenceWriter(Path path) throws IOException {
        super(path);
    }

    @Override
    void write(long sequence, Exchange exchange) throws IOException {
        ObjectNode line = MAPPER.createObjectNode();
        line.put("seq", sequence);
        line.put("call", exchange.call());
        line.put("check", exchange.check());
        line.put("endpoint", exchange.endpoint());
        line.put("started", timestamp(exchange.started()));
        line.put("durationMs", exchange.durationMillis());

        ObjectNode request = line.putObject("request");
        request.put("method", exchange.method());
        request.put("url", exchange.url());
        request.set("headers", headers(exchange.requestHeaders()));
        putBody(request, exchange.requestBody());

        Exchange.Response response = exchange.response();
        if (response != null) {
            ObjectNode node = line.putObject("response");
            node.put("status", response.status());
            node.put("message", response.message());
            node.put("protocol", response.protocol());
            node.set("headers", headers(response.headers()));
            putBody(node, response.body());
        }
        if (exchange.error() != null) {
            line.put("error", exchange.error());
        }

        out.write(MAPPER.writeValueAsString(line));
        out.write('\n');
        out.flush();
    }

    private static void putBody(ObjectNode parent, Exchange.Body body) {
        if (body == null) {
            return;
        }
        ObjectNode node = parent.putObject("body");
        putBodyText(node, body, "encoding");
        if (body.size() >= 0) {
            node.put("size", body.size());
        }
        node.put("truncated", body.truncated());
    }
}
