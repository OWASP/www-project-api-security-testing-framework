package org.owasp.astf.core;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Represents information about an API endpoint to be tested.
 */
public class EndpointInfo {
    private static final Pattern PERCENT_ESCAPE = Pattern.compile("%[0-9A-Fa-f]{2}");

    private final String path;
    private final String method;
    private final String contentType;
    private String requestBody;
    private final boolean requiresAuthentication;
    private String baseUrl;

    // True once an unresolved OpenAPI path-template placeholder (e.g. "/{username}") has been
    // replaced with a real, discovered value (see org.owasp.astf.core.discovery.PathTemplateResolver).
    // Test cases that don't do ID substitution themselves (like BrokenObjectLevelAuthorizationTestCase's
    // cross-user check) use this to know a non-numeric/non-UUID last path segment is still a
    // legitimate, real object identifier rather than a literal, untestable template string.
    private boolean resolvedFromTemplate = false;

    public EndpointInfo(String path, String method) {
        this.path = path;
        this.method = method;
        this.contentType = "application/json";
        this.requiresAuthentication = true;
    }

    public EndpointInfo(String path, String method, String contentType, String requestBody, boolean requiresAuthentication) {
        this.path = path;
        this.method = method;
        this.contentType = contentType;
        this.requestBody = requestBody;
        this.requiresAuthentication = requiresAuthentication;
    }

    public String getPath() {
        return path;
    }

    public String getMethod() {
        return method;
    }

    public String getContentType() {
        return contentType;
    }

    public String getRequestBody() {
        return requestBody;
    }

    public boolean isRequiresAuthentication() {
        return requiresAuthentication;
    }

    public String getBaseUrl() {
        return baseUrl;
    }

    public void setBaseUrl(String baseUrl) {
        this.baseUrl = baseUrl;
    }

    public boolean isResolvedFromTemplate() {
        return resolvedFromTemplate;
    }

    public void setResolvedFromTemplate(boolean resolvedFromTemplate) {
        this.resolvedFromTemplate = resolvedFromTemplate;
    }

    /**
     * Returns the full URL by combining baseUrl and path.
     * Falls back to path alone if baseUrl is not set.
     * <p>
     * The path is percent-encoded before being appended. This matters for any endpoint whose
     * path still contains an unresolved OpenAPI template placeholder (e.g. {@code /{username}})
     * when a test case doesn't resolve or substitute it first: a literal, unencoded {@code {}} in
     * an HTTP request line is invalid per RFC 3986, and different servers handle that
     * inconsistently — some 400 quickly, but at least one real target (VAmPI's dev server, found
     * via live testing) simply hangs the connection with no response at all. Encoding makes the
     * request syntactically valid regardless, so it fails fast (typically a 404) instead of
     * hanging — turning an untestable endpoint into a merely-unproductive one rather than a
     * pipeline stall that silently wastes the timeout budget of every test case that reaches it.
     */
    public String getFullUrl() {
        String encodedPath = encodePath(path);
        if (baseUrl != null && !baseUrl.isEmpty()) {
            String base = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
            String p = encodedPath.startsWith("/") ? encodedPath : "/" + encodedPath;
            return base + p;
        }
        return encodedPath;
    }

    /**
     * Percent-encodes characters in {@code rawPath} that aren't valid in a raw URI path
     * (e.g. {@code {}}, spaces), while leaving already-valid path structure — including
     * legitimately pre-encoded sequences like {@code %20} — untouched. Everything after the first
     * {@code ?} is a query string and stays one.
     */
    private static String encodePath(String rawPath) {
        int question = rawPath.indexOf('?');
        try {
            if (question < 0) {
                return encode(rawPath, false);
            }
            return encode(rawPath.substring(0, question), false) + "?" + encode(rawPath.substring(question + 1), true);
        } catch (URISyntaxException e) {
            return rawPath; // fall back to the original string if it's unencodable for some other reason
        }
    }

    private static String encode(String text, boolean query) throws URISyntaxException {
        // URI's multi-argument constructor always quotes '%', so encode only the text
        // between existing escapes and copy each escape through as it is.
        StringBuilder encoded = new StringBuilder();
        Matcher escape = PERCENT_ESCAPE.matcher(text);
        int start = 0;
        while (escape.find()) {
            encoded.append(encodeSegment(text.substring(start, escape.start()), query));
            encoded.append(escape.group());
            start = escape.end();
        }
        encoded.append(encodeSegment(text.substring(start), query));
        return encoded.toString();
    }

    private static String encodeSegment(String text, boolean query) throws URISyntaxException {
        if (text.isEmpty()) {
            return text;
        }
        if (query) {
            return new URI("http", "placeholder.invalid", "/", text, null).getRawQuery();
        }
        // Prefix a slash so the text is always an absolute path, then drop it again.
        return new URI("http", "placeholder.invalid", "/" + text, null).getRawPath().substring(1);
    }

    @Override
    public String toString() {
        return method + " " + path;
    }
}
