package org.owasp.astf.core.evidence;

import java.time.Instant;
import java.util.List;

/**
 * One HTTP request as it was sent on the wire, and the response or error it got. A redirect or a
 * Basic Auth retry is a separate exchange with the same {@code call} number.
 *
 * @param call            number of the client call this hop belongs to
 * @param check           id of the check that sent it (a test case id, {@code discovery} or
 *                        {@code path-resolution}), or null when no check was running
 * @param endpoint        endpoint the check was testing ({@code METHOD /path}), or null
 * @param started         when the request was sent
 * @param durationMillis  time until the response head and the captured part of its body arrived,
 *                        or until the error
 * @param method          request method
 * @param url             request URL
 * @param requestHeaders  request headers in the order they were sent
 * @param requestBody     request body, or null when there was none
 * @param response        the response, or null when the request failed before one arrived
 * @param error           why the exchange failed, or null
 */
public record Exchange(long call, String check, String endpoint, Instant started, long durationMillis,
                       String method, String url, List<Header> requestHeaders, Body requestBody,
                       Response response, String error) {

    /** A header as sent or received. */
    public record Header(String name, String value) {
    }

    /**
     * A captured message body.
     *
     * @param bytes       the captured bytes, at most {@link EvidenceLog#MAX_BODY_BYTES}
     * @param size        the full size in bytes when known, else -1
     * @param truncated   true when only the first {@link EvidenceLog#MAX_BODY_BYTES} were kept
     * @param contentType the {@code Content-Type}, or null
     */
    public record Body(byte[] bytes, long size, boolean truncated, String contentType) {
    }

    /**
     * The response to a hop.
     *
     * @param status   HTTP status code
     * @param message  reason phrase (empty over HTTP/2)
     * @param protocol protocol, for example {@code http/1.1} or {@code h2}
     * @param headers  response headers in the order they were received
     * @param body     response body (decoded when it was gzip-encoded), or null when it was not captured
     */
    public record Response(int status, String message, String protocol, List<Header> headers, Body body) {
    }
}
