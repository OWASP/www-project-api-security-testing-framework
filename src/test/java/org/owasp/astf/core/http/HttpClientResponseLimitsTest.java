package org.owasp.astf.core.http;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.astf.core.config.ScanConfig;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.SocketPolicy;
import okio.Buffer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("HttpClient limits on what a target can make it read")
class HttpClientResponseLimitsTest {

    private MockWebServer server;
    private String url;

    @BeforeEach
    void setUp() throws IOException {
        server = new MockWebServer();
        server.start();
        url = server.url("/api/items").toString();
    }

    @AfterEach
    void tearDown() throws IOException {
        server.shutdown();
    }

    private ScanConfig config() {
        ScanConfig config = new ScanConfig();
        config.setTargetUrl(server.url("/").toString());
        return config;
    }

    private static Buffer bytes(long size) {
        return new Buffer().write(new byte[(int) size]);
    }

    @Test
    @DisplayName("A body over the limit is cut off at the limit")
    void oversizedBodyIsCutOff() throws IOException {
        server.enqueue(new MockResponse().setBody(bytes(HttpClient.MAX_RESPONSE_BYTES + 5_000)));

        HttpResponse response = new HttpClient(config()).getWithStatus(url, Map.of());

        assertEquals(200, response.getStatusCode());
        assertEquals(HttpClient.MAX_RESPONSE_BYTES, response.getBody().length());
    }

    @Test
    @DisplayName("A body exactly at the limit is read whole")
    void bodyAtLimitIsReadWhole() throws IOException {
        server.enqueue(new MockResponse().setBody(bytes(HttpClient.MAX_RESPONSE_BYTES)));

        assertEquals(HttpClient.MAX_RESPONSE_BYTES, new HttpClient(config()).get(url, Map.of()).length());
    }

    @Test
    @DisplayName("The declared charset still decides how the body is decoded")
    void charsetIsKept() throws IOException {
        server.enqueue(new MockResponse().setHeader("Content-Type", "text/plain; charset=ISO-8859-1")
                .setBody(new Buffer().writeByte(0xE9)));

        assertEquals("\u00e9", new HttpClient(config()).get(url, Map.of()));
    }

    @Test
    @DisplayName("A body sent a byte at a time ends in a timeout that checks read as a slow target")
    void drippedBodyTimesOut() {
        server.enqueue(new MockResponse().setBody("x".repeat(200)).throttleBody(1, 100, TimeUnit.MILLISECONDS));
        HttpClient client = new HttpClient(config(), builder -> builder.callTimeout(Duration.ofMillis(600)));

        assertThrows(SocketTimeoutException.class, () -> client.getWithStatus(url, Map.of()));
        assertFalse(Thread.currentThread().isInterrupted());
    }

    @Test
    @DisplayName("The target counts as unreachable only while no request got a response")
    void unreachableUntilFirstResponse() throws IOException {
        HttpClient client = new HttpClient(config());
        assertFalse(client.isTargetUnreachable(), "nothing was sent yet");

        server.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START));
        assertThrows(IOException.class, () -> client.get(url, Map.of()));
        assertTrue(client.isTargetUnreachable());

        server.enqueue(new MockResponse().setResponseCode(500));
        client.getWithStatus(url, Map.of());
        assertFalse(client.isTargetUnreachable(), "an error status is still an answer");
    }
}
