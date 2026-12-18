package org.owasp.astf.core.evidence;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Set;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

/** One evidence file. Calls are serialized by {@link EvidenceLog}. */
abstract class EvidenceWriter {

    static final ObjectMapper MAPPER = new ObjectMapper();

    private static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rw-------");

    static final String TRUNCATION_NOTE = "Truncated by ASTF after " + EvidenceLog.MAX_BODY_BYTES + " bytes";

    private final Path path;
    protected final Writer out;

    /** Creates {@code path}, readable by its owner only, replacing an existing file or symlink. */
    EvidenceWriter(Path path) throws IOException {
        this.path = path;
        Path file = path.toAbsolutePath();
        if (Files.isDirectory(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException(path + " is a directory");
        }
        // Deleting first means a symlink at this path is replaced, not written through, and a
        // new file never inherits the wider permissions of the one it replaces.
        Files.deleteIfExists(file);
        try {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(OWNER_ONLY));
        } catch (UnsupportedOperationException e) {
            Files.createFile(file); // non-POSIX filesystem: nothing to restrict
        }
        this.out = new BufferedWriter(new OutputStreamWriter(
                Files.newOutputStream(file, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS),
                StandardCharsets.UTF_8));
    }

    Path path() {
        return path;
    }

    abstract void write(long sequence, Exchange exchange) throws IOException;

    void close() throws IOException {
        out.close();
    }

    static String timestamp(Instant instant) {
        return DateTimeFormatter.ISO_INSTANT.format(instant.truncatedTo(ChronoUnit.MILLIS));
    }

    static ArrayNode headers(List<Exchange.Header> headers) {
        ArrayNode array = MAPPER.createArrayNode();
        for (Exchange.Header header : headers) {
            array.addObject().put("name", header.name()).put("value", header.value());
        }
        return array;
    }

    /**
     * Puts the body into {@code node} as {@code text}, or as base64 in {@code text} with
     * {@code encoding: base64} when it is binary.
     *
     * @return true when the body was text
     */
    static boolean putBodyText(ObjectNode node, Exchange.Body body, String encodingField) {
        String text = BodyText.decode(body);
        if (text != null) {
            node.put("text", text);
            return true;
        }
        node.put("text", Base64.getEncoder().encodeToString(body.bytes()));
        node.put(encodingField, "base64");
        return false;
    }
}
