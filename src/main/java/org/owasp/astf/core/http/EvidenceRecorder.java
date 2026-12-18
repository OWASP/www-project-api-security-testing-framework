package org.owasp.astf.core.http;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.evidence.EvidenceLog;
import org.owasp.astf.core.evidence.Exchange;

import okhttp3.Call;
import okhttp3.Headers;
import okhttp3.Interceptor;
import okhttp3.MediaType;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;
import okio.Buffer;
import okio.BufferedSource;
import okio.GzipSource;

/**
 * Feeds every HTTP exchange of a scan to an {@link EvidenceLog}. Installed on the base client, so
 * every client derived from it (no-auth, no-redirect, h2c and client-certificate clients) records too.
 * <p>
 * The network interceptor records each hop as it was sent on the wire: after the cookie jar added
 * its {@code Cookie} header and credentials were kept on the target, including followed redirects
 * and the Basic Auth retry, which a caller never sees. The application interceptor attributes the
 * call to the check running on the calling thread, and records a call that failed without a hop
 * recording that failure: a refused connection or a failed TLS handshake (such as a rejected client
 * certificate) before any hop was sent, or a redirect that could not be followed.
 * </p>
 * <p>
 * Capturing a response body reads up to {@link EvidenceLog#MAX_BODY_BYTES} of it ahead of the
 * caller with {@link BufferedSource#peek()}, so the caller still reads the whole body. A read
 * error while capturing is the error the caller would have got, so it is passed on.
 * </p>
 */
final class EvidenceRecorder {
    private static final Logger logger = LogManager.getLogger(EvidenceRecorder.class);

    private final EvidenceLog log;
    private final AtomicLong callCounter = new AtomicLong();
    private final Map<Call, CallState> activeCalls = new ConcurrentHashMap<>();

    private static final class CallState {
        final long id;
        final EvidenceLog.Source source;
        // The failure a hop already recorded, so the call does not record it a second time.
        volatile Throwable recordedFailure;

        CallState(long id, EvidenceLog.Source source) {
            this.id = id;
            this.source = source;
        }
    }

    EvidenceRecorder(EvidenceLog log) {
        this.log = log;
    }

    /** Application interceptor: one invocation per call, on the calling thread. */
    Response interceptCall(Interceptor.Chain chain) throws IOException {
        Call call = chain.call();
        CallState state = new CallState(callCounter.incrementAndGet(), EvidenceLog.currentSource());
        activeCalls.put(call, state);
        Instant started = Instant.now();
        long start = System.nanoTime();
        try {
            return chain.proceed(chain.request());
        } catch (IOException | RuntimeException e) {
            if (e != state.recordedFailure) {
                Request request = chain.request();
                record(exchange(state, started, start, request, headers(request.headers()),
                        captureRequestBody(request), null, describe(e)));
            }
            throw e;
        } finally {
            activeCalls.remove(call);
        }
    }

    /** Network interceptor: one invocation per hop actually sent. */
    Response interceptHop(Interceptor.Chain chain) throws IOException {
        CallState state = activeCalls.get(chain.call());
        if (state == null) {
            state = new CallState(callCounter.incrementAndGet(), EvidenceLog.currentSource());
        }
        Request request = chain.request();
        List<Exchange.Header> requestHeaders = headers(request.headers());
        Exchange.Body requestBody = captureRequestBody(request);
        Instant started = Instant.now();
        long start = System.nanoTime();

        Response response;
        try {
            response = chain.proceed(request);
        } catch (IOException | RuntimeException e) {
            state.recordedFailure = e;
            record(exchange(state, started, start, request, requestHeaders, requestBody, null, describe(e)));
            throw e;
        }

        Exchange.Body responseBody;
        try {
            responseBody = captureResponseBody(response);
        } catch (IOException e) {
            state.recordedFailure = e;
            record(exchange(state, started, start, request, requestHeaders, requestBody,
                    toResponse(response, null), describe(e)));
            response.close();
            throw e;
        } catch (RuntimeException e) {
            // A problem in the evidence capture itself must never change what the caller gets.
            responseBody = null;
        }
        record(exchange(state, started, start, request, requestHeaders, requestBody,
                toResponse(response, responseBody), null));
        return response;
    }

    /**
     * Hands an exchange to the log. Never throws, not even an Error: a fault in the evidence code
     * must not fail the call, or replace the error the caller is about to get.
     */
    private void record(Exchange exchange) {
        try {
            log.record(exchange);
        } catch (Throwable e) {
            logger.warn("Could not record an exchange in the evidence log: {}", describe(e));
        }
    }

    private static Exchange exchange(CallState state, Instant started, long startNanos, Request request,
                                     List<Exchange.Header> requestHeaders, Exchange.Body requestBody,
                                     Exchange.Response response, String error) {
        EvidenceLog.Source source = state.source;
        return new Exchange(state.id, source != null ? source.check() : null,
                source != null ? source.endpoint() : null, started,
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos),
                request.method(), request.url().toString(), requestHeaders, requestBody, response, error);
    }

    private static Exchange.Response toResponse(Response response, Exchange.Body body) {
        return new Exchange.Response(response.code(), response.message(), response.protocol().toString(),
                headers(response.headers()), body);
    }

    private static List<Exchange.Header> headers(Headers headers) {
        List<Exchange.Header> list = new ArrayList<>(headers.size());
        for (int i = 0; i < headers.size(); i++) {
            list.add(new Exchange.Header(headers.name(i), headers.value(i)));
        }
        return list;
    }

    private static Exchange.Body captureRequestBody(Request request) {
        try {
            return readRequestBody(request);
        } catch (RuntimeException e) {
            // A problem in the evidence capture itself must never stop the request.
            return null;
        }
    }

    private static Exchange.Body readRequestBody(Request request) {
        RequestBody body = request.body();
        if (body == null) {
            return null;
        }
        String contentType = contentType(body.contentType(), request.header("Content-Type"));
        long size;
        try {
            size = body.contentLength();
        } catch (IOException e) {
            size = -1;
        }
        if (body.isOneShot() || body.isDuplex()) {
            // Reading it here would consume it before it is sent.
            return new Exchange.Body(new byte[0], size, size != 0, contentType);
        }
        Buffer buffer = new Buffer();
        try {
            body.writeTo(buffer);
            long total = buffer.size();
            byte[] bytes = buffer.readByteArray(Math.min(total, EvidenceLog.MAX_BODY_BYTES));
            return new Exchange.Body(bytes, total, total > EvidenceLog.MAX_BODY_BYTES, contentType);
        } catch (IOException e) {
            return new Exchange.Body(new byte[0], size, true, contentType);
        }
    }

    private static Exchange.Body captureResponseBody(Response response) throws IOException {
        ResponseBody body = response.body();
        if (body == null || !promisesBody(response)) {
            return null;
        }
        String contentType = contentType(body.contentType(), response.header("Content-Type"));
        long limit = EvidenceLog.MAX_BODY_BYTES + 1L;

        // Network errors here are the ones the caller would get reading the body: let them through.
        Buffer raw = new Buffer();
        BufferedSource peek = body.source().peek();
        while (raw.size() < limit) {
            if (peek.read(raw, limit - raw.size()) == -1) {
                break;
            }
        }
        boolean rawTruncated = raw.size() > EvidenceLog.MAX_BODY_BYTES;

        if ("gzip".equalsIgnoreCase(response.header("Content-Encoding")) && raw.size() > 0) {
            // OkHttp decompresses after the network interceptors, so record what the caller reads.
            Buffer decoded = new Buffer();
            boolean complete = false;
            try (GzipSource gzip = new GzipSource(raw.copy())) {
                while (decoded.size() < limit) {
                    if (gzip.read(decoded, limit - decoded.size()) == -1) {
                        complete = true;
                        break;
                    }
                }
            } catch (IOException e) {
                // The capture ended inside the gzip stream, or it is not gzip: keep what decoded.
            }
            if (decoded.size() > 0) {
                boolean truncated = decoded.size() > EvidenceLog.MAX_BODY_BYTES || !complete;
                byte[] bytes = decoded.readByteArray(Math.min(decoded.size(), EvidenceLog.MAX_BODY_BYTES));
                return new Exchange.Body(bytes, truncated ? -1 : bytes.length, truncated, contentType);
            }
        }

        byte[] bytes = raw.readByteArray(Math.min(raw.size(), EvidenceLog.MAX_BODY_BYTES));
        long size = rawTruncated ? body.contentLength() : bytes.length;
        return new Exchange.Body(bytes, size, rawTruncated, contentType);
    }

    /** Same rule as OkHttp: HEAD responses, 1xx, 204 and 304 have no body unless one is declared. */
    private static boolean promisesBody(Response response) {
        if ("HEAD".equals(response.request().method())) {
            return false;
        }
        int code = response.code();
        if ((code < 100 || code >= 200) && code != 204 && code != 304) {
            return true;
        }
        String length = response.header("Content-Length");
        return (length != null && !length.equals("-1"))
                || "chunked".equalsIgnoreCase(response.header("Transfer-Encoding"));
    }

    private static String contentType(MediaType mediaType, String header) {
        return mediaType != null ? mediaType.toString() : header;
    }

    private static String describe(Throwable e) {
        return e.getMessage() != null ? e.getClass().getSimpleName() + ": " + e.getMessage()
                : e.getClass().getSimpleName();
    }
}
