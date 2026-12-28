package org.owasp.astf.core.evidence;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.result.EvidenceMasking;

/**
 * Removes secrets from an {@link Exchange} before it is written to an evidence file. Deliberately
 * narrow: it redacts by header name, cookie, query and form parameter, JSON key, and the exact
 * values of the secrets the scan was configured with. Everything else is kept, because the point of
 * the evidence log is to show what was really sent.
 */
final class EvidenceRedactor {

    static final String MARKER = EvidenceMasking.MARKER;

    // Shorter configured values (a 3-character password, say) are too common to replace wherever
    // they occur without destroying the log. They are still redacted where they travel as
    // credentials: in credential headers, cookies, token-like parameters and JSON keys.
    private static final int MIN_SECRET_LENGTH = 4;

    // Custom headers that only describe how to frame or decode a message. Every other header the
    // user configured is treated as part of the scan's identity, as HttpClient does.
    private static final Set<String> PROTOCOL_HEADERS = Set.of(
            "accept", "contenttype", "useragent", "acceptlanguage", "acceptencoding");

    // Fragments of a normalized header name (lower case, without '-' and '_') that carry a
    // credential: X-Auth-Token, X-API-Key, Ocp-Apim-Subscription-Key, X-Session-Id... "auth" is
    // matched separately so that WWW-Authenticate and Authentication-Info, which describe a
    // challenge, are kept.
    private static final List<String> CREDENTIAL_HEADER_FRAGMENTS = List.of(
            "token", "secret", "key", "password", "passwd", "session", "signature", "credential");

    // A normalized JSON key (lower case, without '-', '_', '.' and spaces) ending in one of these
    // holds a credential: password, newPassword, client_secret, access_token, api-key, sessionId...
    private static final List<String> CREDENTIAL_JSON_KEY_SUFFIXES = List.of(
            "password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "privatekey",
            "sessionid", "jwt", "authorization", "credential", "credentials", "cookie");

    // A JSON member whose value is a string: "key" : "value". Keys longer than 200 characters are
    // not names a credential would use. Java's regex engine recurses once per repetition of an
    // alternation, which overflows the stack on a value of a few thousand characters, so the value
    // is matched as runs of plain characters between escapes, with possessive quantifiers that run
    // as loops. The key's alternation is bounded by {1,200}.
    private static final Pattern JSON_STRING_MEMBER = Pattern.compile(
            "\"((?:[^\"\\\\]|\\\\.){1,200})\"(\\s*:\\s*)\"([^\"\\\\]*+(?:\\\\.[^\"\\\\]*+)*+)\"");

    private final Set<String> configuredHeaderNames;
    private final List<String> secrets;

    EvidenceRedactor(ScanConfig config) {
        Set<String> headerNames = new LinkedHashSet<>();
        Set<String> secretValues = new LinkedHashSet<>();

        String apiKeyHeader = config.getApiKeyHeader() != null ? config.getApiKeyHeader() : "X-API-Key";
        if (config.getApiKey() != null && !config.getApiKey().isEmpty()) {
            headerNames.add(normalize(apiKeyHeader));
        }
        for (Map.Entry<String, String> header : config.getHeaders().entrySet()) {
            String name = normalize(header.getKey());
            if (PROTOCOL_HEADERS.contains(name)) {
                continue;
            }
            headerNames.add(name);
            // Configured values are only replaced everywhere when the header is a credential;
            // "X-Tenant: acme" would otherwise blank out every "acme" in every body.
            if (isCredentialHeaderName(name) || name.equals(normalize(apiKeyHeader))) {
                String value = header.getValue();
                secretValues.add(value);
                // "Authorization: Bearer <token>" given with --header: the token alone is the secret.
                int space = value != null ? value.indexOf(' ') : -1;
                if (space > 0) {
                    secretValues.add(value.substring(space + 1).trim());
                }
            }
        }

        secretValues.add(config.getBearerToken());
        secretValues.add(config.getSecondaryBearerToken());
        secretValues.add(config.getAdminToken());
        secretValues.add(config.getApiKey());
        secretValues.add(config.getBasicAuthPassword());
        secretValues.add(config.getProxyPassword());
        secretValues.add(config.getClientCertPassword());
        secretValues.add(config.getInvalidClientCertPassword());
        if (config.getBasicAuthUsername() != null && config.getBasicAuthPassword() != null) {
            // What OkHttp's Credentials.basic() puts after "Basic ".
            secretValues.add(Base64.getEncoder().encodeToString(
                    (config.getBasicAuthUsername() + ":" + config.getBasicAuthPassword())
                            .getBytes(StandardCharsets.ISO_8859_1)));
        }

        List<String> expanded = new ArrayList<>();
        for (String value : secretValues) {
            if (value == null || value.length() < MIN_SECRET_LENGTH) {
                continue;
            }
            expanded.add(value);
            // A secret sent in a query string or form body may be percent-encoded.
            String encoded = URLEncoder.encode(value, StandardCharsets.UTF_8);
            if (!encoded.equals(value)) {
                expanded.add(encoded);
            }
        }
        // Longest first, so a secret that contains another one is replaced as a whole.
        expanded.sort(Comparator.comparingInt(String::length).reversed());

        this.configuredHeaderNames = Set.copyOf(headerNames);
        this.secrets = List.copyOf(new LinkedHashSet<>(expanded));
    }

    Exchange redact(Exchange exchange) {
        Exchange.Response response = exchange.response();
        if (response != null) {
            response = new Exchange.Response(response.status(), response.message(), response.protocol(),
                    redactHeaders(response.headers()), redactBody(response.body()));
        }
        return new Exchange(exchange.call(), exchange.check(), exchange.endpoint(), exchange.started(),
                exchange.durationMillis(), exchange.method(), redactUrl(exchange.url()),
                redactHeaders(exchange.requestHeaders()), redactBody(exchange.requestBody()), response,
                replaceSecrets(exchange.error()));
    }

    String redactUrl(String url) {
        return replaceSecrets(EvidenceMasking.maskLocation(url));
    }

    List<Exchange.Header> redactHeaders(List<Exchange.Header> headers) {
        List<Exchange.Header> redacted = new ArrayList<>(headers.size());
        for (Exchange.Header header : headers) {
            redacted.add(new Exchange.Header(header.name(), redactHeaderValue(header.name(), header.value())));
        }
        return redacted;
    }

    private String redactHeaderValue(String name, String value) {
        if (value == null) {
            return null;
        }
        String normalized = normalize(name);
        switch (normalized) {
            case "authorization", "proxyauthorization" -> {
                // Keep the scheme ("Bearer", "Basic"): whether a credential was sent, and which
                // kind, is often exactly what the evidence has to show.
                int space = value.indexOf(' ');
                return space > 0 ? value.substring(0, space) + " " + MARKER : MARKER;
            }
            case "cookie", "cookie2" -> {
                return maskCookieHeader(value);
            }
            case "setcookie", "setcookie2" -> {
                return replaceSecrets(EvidenceMasking.maskSetCookie(value));
            }
            case "location", "contentlocation" -> {
                return redactUrl(value);
            }
            default -> {
                if (configuredHeaderNames.contains(normalized) || isCredentialHeaderName(normalized)) {
                    return MARKER;
                }
                return replaceSecrets(value);
            }
        }
    }

    private static boolean isCredentialHeaderName(String normalized) {
        if (CREDENTIAL_HEADER_FRAGMENTS.stream().anyMatch(normalized::contains)) {
            return true;
        }
        return normalized.contains("auth") && !normalized.contains("authenticat");
    }

    /** Keeps each cookie's name and replaces its value: {@code a=[REDACTED]; b=[REDACTED]}. */
    private static String maskCookieHeader(String value) {
        StringBuilder masked = new StringBuilder();
        for (String pair : value.split(";")) {
            if (masked.length() > 0) {
                masked.append(';');
            }
            int eq = pair.indexOf('=');
            masked.append(eq >= 0 ? pair.substring(0, eq + 1) + MARKER : pair);
        }
        return masked.toString();
    }

    Exchange.Body redactBody(Exchange.Body body) {
        if (body == null || body.bytes() == null || body.bytes().length == 0) {
            return body;
        }
        String text = BodyText.decode(body);
        byte[] redacted;
        if (text != null) {
            String result = replaceSecrets(text);
            result = maskJsonCredentials(result);
            if (body.contentType() != null
                    && body.contentType().toLowerCase(Locale.ROOT).contains("x-www-form-urlencoded")) {
                result = EvidenceMasking.maskFormParameters(result);
            }
            redacted = result.getBytes(StandardCharsets.UTF_8);
        } else {
            redacted = replaceSecrets(body.bytes());
        }
        return new Exchange.Body(redacted, body.size(), body.truncated(), body.contentType());
    }

    static String maskJsonCredentials(String text) {
        Matcher m = JSON_STRING_MEMBER.matcher(text);
        return m.replaceAll(r -> {
            if (!isCredentialJsonKey(r.group(1))) {
                return Matcher.quoteReplacement(r.group());
            }
            return Matcher.quoteReplacement("\"" + r.group(1) + "\"" + r.group(2) + "\"" + MARKER + "\"");
        });
    }

    private static boolean isCredentialJsonKey(String key) {
        String normalized = key.toLowerCase(Locale.ROOT).replaceAll("[-_. ]", "");
        return CREDENTIAL_JSON_KEY_SUFFIXES.stream().anyMatch(normalized::endsWith);
    }

    private String replaceSecrets(String text) {
        if (text == null) {
            return null;
        }
        String result = text;
        for (String secret : secrets) {
            result = result.replace(secret, MARKER);
        }
        return result;
    }

    private byte[] replaceSecrets(byte[] bytes) {
        byte[] result = bytes;
        byte[] marker = MARKER.getBytes(StandardCharsets.UTF_8);
        for (String secret : secrets) {
            result = replaceAll(result, secret.getBytes(StandardCharsets.UTF_8), marker);
        }
        return result;
    }

    private static byte[] replaceAll(byte[] data, byte[] target, byte[] replacement) {
        java.io.ByteArrayOutputStream out = null;
        int copiedUpTo = 0;
        for (int i = 0; i <= data.length - target.length; ) {
            if (regionMatches(data, i, target)) {
                if (out == null) {
                    out = new java.io.ByteArrayOutputStream(data.length);
                }
                out.write(data, copiedUpTo, i - copiedUpTo);
                out.writeBytes(replacement);
                i += target.length;
                copiedUpTo = i;
            } else {
                i++;
            }
        }
        if (out == null) {
            return data;
        }
        out.write(data, copiedUpTo, data.length - copiedUpTo);
        return out.toByteArray();
    }

    private static boolean regionMatches(byte[] data, int offset, byte[] target) {
        for (int j = 0; j < target.length; j++) {
            if (data[offset + j] != target[j]) {
                return false;
            }
        }
        return true;
    }

    private static String normalize(String headerName) {
        return headerName.toLowerCase(Locale.ROOT).replace("-", "").replace("_", "");
    }
}
