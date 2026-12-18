package org.owasp.astf.core.evidence;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.config.ScanConfig;

/**
 * Records every HTTP exchange of a scan to the evidence files the user asked for: JSON Lines
 * ({@code --evidence-log}) and HAR 1.2 ({@code --evidence-har}). Both are written as the scan runs,
 * owner-readable only, with secrets redacted unless {@code --evidence-include-secrets} is set, and
 * with each body capped at {@link #MAX_BODY_BYTES}.
 * <p>
 * Each exchange carries the check and endpoint that were running on the thread that sent it, set
 * with {@link #attribute}. Safe to call from many threads at once; exchanges recorded after
 * {@link #close} are dropped.
 * </p>
 */
public final class EvidenceLog implements AutoCloseable {
    private static final Logger logger = LogManager.getLogger(EvidenceLog.class);

    /** Bodies longer than this are cut, and the exchange says so. */
    public static final int MAX_BODY_BYTES = 64 * 1024;

    private static final ThreadLocal<Source> CURRENT_SOURCE = new ThreadLocal<>();

    private final EvidenceRedactor redactor;
    private final List<EvidenceWriter> writers;
    private final Object lock = new Object();
    private long sequence;
    private boolean closed;

    private EvidenceLog(EvidenceRedactor redactor, List<EvidenceWriter> writers) {
        this.redactor = redactor;
        this.writers = writers;
    }

    /** @return true when the configuration asks for a JSON Lines or HAR evidence file */
    public static boolean isRequested(ScanConfig config) {
        return isSet(config.getEvidenceLogFile()) || isSet(config.getEvidenceHarFile());
    }

    /**
     * Creates the evidence files named in the configuration, replacing existing files.
     *
     * @return the open log, or null when the configuration asks for no evidence file
     * @throws IOException if a file cannot be created
     */
    public static EvidenceLog open(ScanConfig config) throws IOException {
        if (!isRequested(config)) {
            return null;
        }
        List<EvidenceWriter> writers = new ArrayList<>();
        try {
            if (isSet(config.getEvidenceLogFile())) {
                writers.add(new JsonLinesEvidenceWriter(Path.of(config.getEvidenceLogFile())));
            }
            if (isSet(config.getEvidenceHarFile())) {
                writers.add(new HarEvidenceWriter(Path.of(config.getEvidenceHarFile())));
            }
        } catch (IOException | RuntimeException e) {
            for (EvidenceWriter writer : writers) {
                closeQuietly(writer);
            }
            throw e;
        }
        EvidenceRedactor redactor = config.isEvidenceIncludeSecrets() ? null : new EvidenceRedactor(config);
        if (redactor == null) {
            logger.warn("Evidence files will contain the scan's credentials, cookies and other secrets unredacted");
        }
        return new EvidenceLog(redactor, writers);
    }

    /**
     * Writes one exchange to every evidence file. Never throws: a file that cannot be written is
     * reported once and skipped from then on, so evidence problems never stop a scan.
     */
    public void record(Exchange exchange) {
        Exchange entry;
        try {
            entry = redactor != null ? redactor.redact(exchange) : exchange;
        } catch (Throwable e) {
            // Even an Error: this runs inside the HTTP call that is being recorded.
            logger.warn("Could not prepare an exchange for the evidence log: {}", e.toString());
            return;
        }
        synchronized (lock) {
            if (closed) {
                return;
            }
            long seq = ++sequence;
            for (Iterator<EvidenceWriter> it = writers.iterator(); it.hasNext(); ) {
                EvidenceWriter writer = it.next();
                try {
                    writer.write(seq, entry);
                } catch (IOException | RuntimeException e) {
                    logger.error("Could not write to evidence file {}: {}. Later exchanges are not written to it.",
                            writer.path(), e.getMessage());
                    it.remove();
                    closeQuietly(writer);
                }
            }
        }
    }

    /** @return how many exchanges have been recorded so far */
    public long getRecordedCount() {
        synchronized (lock) {
            return sequence;
        }
    }

    /** Completes and closes the evidence files. Problems are logged, not thrown. */
    @Override
    public void close() {
        synchronized (lock) {
            if (closed) {
                return;
            }
            closed = true;
            for (EvidenceWriter writer : writers) {
                try {
                    writer.close();
                } catch (IOException e) {
                    logger.error("Could not complete evidence file {}: {}", writer.path(), e.getMessage());
                }
            }
        }
    }

    /**
     * Attributes the exchanges sent by the current thread to a check until the returned scope is
     * closed, which restores the previous attribution.
     *
     * @param check    a test case id, or a scan phase such as {@code discovery}
     * @param endpoint the endpoint being tested ({@code METHOD /path}), or null
     */
    public static Attribution attribute(String check, String endpoint) {
        Source previous = CURRENT_SOURCE.get();
        CURRENT_SOURCE.set(new Source(check, endpoint));
        return new Attribution(previous);
    }

    /** @return the check and endpoint the current thread is working on, or null */
    public static Source currentSource() {
        return CURRENT_SOURCE.get();
    }

    /** The check, and the endpoint it was testing, that sent an exchange. */
    public record Source(String check, String endpoint) {
    }

    /** Restores the previous attribution when closed. */
    public static final class Attribution implements AutoCloseable {
        private final Source previous;

        private Attribution(Source previous) {
            this.previous = previous;
        }

        @Override
        public void close() {
            if (previous == null) {
                CURRENT_SOURCE.remove();
            } else {
                CURRENT_SOURCE.set(previous);
            }
        }
    }

    private static boolean isSet(String value) {
        return value != null && !value.isBlank();
    }

    private static void closeQuietly(EvidenceWriter writer) {
        try {
            writer.close();
        } catch (IOException e) {
            logger.debug("Could not close evidence file {}: {}", writer.path(), e.getMessage());
        }
    }
}
