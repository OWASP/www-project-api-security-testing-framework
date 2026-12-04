package org.owasp.astf.core.evidence;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Locale;

import org.owasp.astf.core.VersionInfo;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Writes a HAR 1.2 file ({@code --evidence-har}) that OWASP ZAP and browser developer tools can
 * import. Entries are streamed as the scan runs; the file is valid JSON once it is closed at the end
 * of the scan. ASTF's own fields ({@code _check}, {@code _endpoint}, {@code _call}, {@code _error})
 * start with an underscore, as the HAR specification requires for custom fields.
 */
final class HarEvidenceWriter extends EvidenceWriter {

    private boolean firstEntry = true;

    HarEvidenceWriter(Path path) throws IOException {
        super(path);
        ObjectNode creator = MAPPER.createObjectNode()
                .put("name", "OWASP API Security Testing Framework")
                .put("version", VersionInfo.getVersion());
        try {
            out.write("{\"log\":{\"version\":\"1.2\",\"creator\":" + MAPPER.writeValueAsString(creator)
                    + ",\"pages\":[],\"entries\":[");
            out.flush();
        } catch (IOException e) {
            out.close();
            throw e;
        }
    }

    @Override
    void write(long sequence, Exchange exchange) throws IOException {
        Exchange.Response response = exchange.response();
        String httpVersion = response != null ? httpVersion(response.protocol()) : "HTTP/1.1";

        ObjectNode entry = MAPPER.createObjectNode();
        entry.put("startedDateTime", timestamp(exchange.started()));
        entry.put("time", exchange.durationMillis());

        ObjectNode request = entry.putObject("request");
        request.put("method", exchange.method());
        request.put("url", exchange.url());
        request.put("httpVersion", httpVersion);
        request.putArray("cookies");
        request.set("headers", headers(exchange.requestHeaders()));
        request.set("queryString", queryString(exchange.url()));
        Exchange.Body requestBody = exchange.requestBody();
        if (requestBody != null) {
            ObjectNode postData = request.putObject("postData");
            postData.put("mimeType", requestBody.contentType() != null ? requestBody.contentType() : "");
            putBodyText(postData, requestBody, "_encoding");
            if (requestBody.truncated()) {
                postData.put("comment", TRUNCATION_NOTE);
            }
        }
        request.put("headersSize", -1);
        request.put("bodySize", requestBody != null ? requestBody.size() : 0);

        ObjectNode responseNode = entry.putObject("response");
        if (response != null) {
            responseNode.put("status", response.status());
            responseNode.put("statusText", response.message() != null ? response.message() : "");
            responseNode.put("httpVersion", httpVersion);
            responseNode.putArray("cookies");
            responseNode.set("headers", headers(response.headers()));
            ObjectNode content = responseNode.putObject("content");
            Exchange.Body body = response.body();
            if (body != null) {
                content.put("size", body.size() >= 0 ? body.size() : body.bytes().length);
                content.put("mimeType", body.contentType() != null ? body.contentType() : "");
                putBodyText(content, body, "encoding");
                if (body.truncated()) {
                    content.put("comment", TRUNCATION_NOTE);
                }
            } else {
                content.put("size", 0);
                content.put("mimeType", "");
            }
            responseNode.put("redirectURL", headerValue(response, "Location"));
        } else {
            // A request that got no response, as browsers record a failed request.
            responseNode.put("status", 0);
            responseNode.put("statusText", "");
            responseNode.put("httpVersion", "");
            responseNode.putArray("cookies");
            responseNode.putArray("headers");
            responseNode.putObject("content").put("size", 0).put("mimeType", "");
            responseNode.put("redirectURL", "");
        }
        if (exchange.error() != null) {
            responseNode.put("_error", exchange.error());
        }
        responseNode.put("headersSize", -1);
        responseNode.put("bodySize", -1);

        entry.putObject("cache");
        entry.putObject("timings").put("send", 0).put("wait", exchange.durationMillis()).put("receive", 0);
        entry.put("_check", exchange.check());
        entry.put("_endpoint", exchange.endpoint());
        entry.put("_call", exchange.call());

        out.write(firstEntry ? "\n" : ",\n");
        out.write(MAPPER.writeValueAsString(entry));
        out.flush();
        firstEntry = false;
    }

    @Override
    void close() throws IOException {
        try {
            out.write("\n]}}\n");
        } finally {
            super.close();
        }
    }

    static String httpVersion(String protocol) {
        if (protocol == null) {
            return "HTTP/1.1";
        }
        return switch (protocol.toLowerCase(Locale.ROOT)) {
            case "http/1.0" -> "HTTP/1.0";
            case "http/1.1" -> "HTTP/1.1";
            case "h2", "h2_prior_knowledge" -> "HTTP/2";
            default -> protocol.toUpperCase(Locale.ROOT);
        };
    }

    private static String headerValue(Exchange.Response response, String name) {
        for (Exchange.Header header : response.headers()) {
            if (header.name().equalsIgnoreCase(name)) {
                return header.value();
            }
        }
        return "";
    }

    static ArrayNode queryString(String url) {
        ArrayNode params = MAPPER.createArrayNode();
        int question = url.indexOf('?');
        if (question < 0) {
            return params;
        }
        int hash = url.indexOf('#', question);
        String query = hash >= 0 ? url.substring(question + 1, hash) : url.substring(question + 1);
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String name = eq >= 0 ? pair.substring(0, eq) : pair;
            String value = eq >= 0 ? pair.substring(eq + 1) : "";
            params.addObject().put("name", decode(name)).put("value", decode(value));
        }
        return params;
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value;
        }
    }
}
