package org.owasp.astf.core.config;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Supplier;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Finds the keys of a config file that ASTF does not read, so that a misspelled, nested or
 * unsupported key fails the load instead of silently doing nothing.
 * <p>
 * There is no separate list of supported keys. The parsed file is wrapped so that every key the
 * parser looks up is recorded, and after parsing, a key that was never looked up is unknown. A new
 * setting is therefore known as soon as {@link ConfigLoader} reads it. The one rule for the parser
 * is to look up every key it supports even where it then ignores the value (an endpoint entry
 * without a path, say), so that the key is not reported.
 * </p>
 * <p>
 * In YAML and JSON files, nested mappings ({@code proxy}, {@code basicAuth}, each entry of
 * {@code endpoints}) are checked the same way. A mapping that the parser iterates ({@code headers},
 * whose keys are header names) or never reads by key (an endpoint's {@code requestBody}) is
 * free-form and is not checked.
 * </p>
 */
final class ConfigKeyCheck {

    private static final String CREDENTIAL_NOTE = "Pass the bearer token, secondary token, API key and "
            + "client certificate on the command line (--token, --secondary-token, --api-key, --client-cert), "
            + "or send a token as a header under headers. HTTP Basic credentials go under basicAuth.";

    /** A key the parser did not read, with the key that was probably meant, if any. */
    private record UnknownKey(String path, String suggestion, boolean credential) {
        static UnknownKey of(String path, String key, Collection<String> known) {
            String suggestion = closest(key, known);
            return new UnknownKey(path, suggestion, suggestion == null && looksLikeCredential(key));
        }

        @Override
        public String toString() {
            return suggestion != null ? path + " (did you mean " + suggestion + "?)" : path;
        }
    }

    private ConfigKeyCheck() {
    }

    /** @return a copy of the parsed tree that records which keys are looked up in its mappings */
    static JsonNode track(JsonNode node) {
        if (node instanceof ObjectNode object) {
            Map<String, JsonNode> children = new LinkedHashMap<>();
            object.properties().forEach(entry -> children.put(entry.getKey(), track(entry.getValue())));
            return new TrackingObjectNode(children);
        }
        if (node instanceof ArrayNode array) {
            List<JsonNode> elements = new ArrayList<>(array.size());
            array.forEach(element -> elements.add(track(element)));
            return new ArrayNode(JsonNodeFactory.instance, elements);
        }
        return node;
    }

    /** @return a copy of the properties that records which keys are looked up */
    static Properties track(Properties properties) {
        TrackingProperties tracked = new TrackingProperties();
        tracked.putAll(properties);
        return tracked;
    }

    /**
     * Fails when the file had keys that the parser did not look up.
     *
     * @param tracked  the tree returned by {@link #track(JsonNode)}, after it was parsed
     * @param filePath the config file, for the message
     * @throws IllegalArgumentException listing every unknown key
     */
    static void rejectUnknownKeys(JsonNode tracked, String filePath) {
        List<UnknownKey> unknown = new ArrayList<>();
        collect(tracked, "", unknown);
        reject(unknown, filePath);
    }

    /**
     * Fails when the file had keys that the parser did not look up.
     *
     * @param tracked  the properties returned by {@link #track(Properties)}, after they were parsed
     * @param filePath the config file, for the message
     * @throws IllegalArgumentException listing every unknown key
     */
    static void rejectUnknownKeys(Properties tracked, String filePath) {
        if (!(tracked instanceof TrackingProperties properties)) {
            throw new IllegalArgumentException("Properties were not created by ConfigKeyCheck.track");
        }
        List<UnknownKey> unknown = new ArrayList<>();
        for (String key : new TreeSet<>(properties.stringPropertyNames())) {
            if (!properties.lookedUp.contains(key)) {
                unknown.add(UnknownKey.of(key, key, properties.lookedUp));
            }
        }
        reject(unknown, filePath);
    }

    private static void collect(JsonNode node, String path, List<UnknownKey> unknown) {
        if (node instanceof TrackingObjectNode object) {
            if (object.iterated || object.lookedUp.isEmpty()) {
                return;
            }
            for (Map.Entry<String, JsonNode> child : object.children()) {
                String key = child.getKey();
                String childPath = path.isEmpty() ? key : path + "." + key;
                if (object.lookedUp.contains(key)) {
                    collect(child.getValue(), childPath, unknown);
                } else {
                    unknown.add(UnknownKey.of(childPath, key, object.lookedUp));
                }
            }
        } else if (node instanceof ArrayNode array) {
            for (int i = 0; i < array.size(); i++) {
                collect(array.get(i), path + "[" + i + "]", unknown);
            }
        }
    }

    private static void reject(List<UnknownKey> unknown, String filePath) {
        if (unknown.isEmpty()) {
            return;
        }
        StringBuilder message = new StringBuilder()
                .append(unknown.size() == 1 ? "Unknown key" : "Unknown keys")
                .append(" in config file ").append(filePath)
                .append(". ASTF does not read ").append(unknown.size() == 1 ? "it" : "them")
                .append(", so ").append(unknown.size() == 1 ? "it would have" : "they would have")
                .append(" no effect:");
        for (UnknownKey key : unknown) {
            message.append("\n  ").append(key);
        }
        if (unknown.stream().anyMatch(UnknownKey::credential)) {
            message.append("\n").append(CREDENTIAL_NOTE);
        }
        message.append("\nKey names are case-sensitive. docs/examples/scan-config.yaml in the ASTF repository shows")
                .append(" every supported key.");
        throw new IllegalArgumentException(message.toString());
    }

    /**
     * @return the known key that differs from {@code key} only in case or separators, or else by at
     *     most two edits (one for keys shorter than six characters), or null
     */
    static String closest(String key, Collection<String> known) {
        String normalized = normalize(key);
        String best = null;
        int bestDistance = Integer.MAX_VALUE;
        for (String candidate : known) {
            if (normalize(candidate).equals(normalized)) {
                return candidate;
            }
            int distance = editDistance(key.toLowerCase(Locale.ROOT), candidate.toLowerCase(Locale.ROOT));
            if (distance < bestDistance) {
                best = candidate;
                bestDistance = distance;
            }
        }
        // Two edits on a short key could turn it into almost anything.
        int allowed = key.length() >= 6 ? 2 : 1;
        return bestDistance <= allowed ? best : null;
    }

    private static boolean looksLikeCredential(String key) {
        String normalized = normalize(key);
        return normalized.contains("token") || normalized.contains("bearer") || normalized.contains("apikey")
                || normalized.contains("cert") || normalized.contains("auth") || normalized.contains("credential")
                || normalized.contains("password") || normalized.contains("secret") || normalized.equals("jwt")
                || normalized.equals("username");
    }

    private static String normalize(String key) {
        return key.toLowerCase(Locale.ROOT).replace("-", "").replace("_", "").replace(".", "");
    }

    /** Edits needed to turn one string into the other, counting a swap of neighbours as one. */
    private static int editDistance(String a, String b) {
        int[][] d = new int[a.length() + 1][b.length() + 1];
        for (int i = 0; i <= a.length(); i++) {
            d[i][0] = i;
        }
        for (int j = 0; j <= b.length(); j++) {
            d[0][j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                d[i][j] = Math.min(d[i - 1][j - 1] + cost, Math.min(d[i - 1][j], d[i][j - 1]) + 1);
                if (i > 1 && j > 1 && a.charAt(i - 1) == b.charAt(j - 2) && a.charAt(i - 2) == b.charAt(j - 1)) {
                    d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
                }
            }
        }
        return d[a.length()][b.length()];
    }

    /**
     * A mapping that records the keys looked up in it. {@code has} and {@code hasNonNull} go
     * through {@link #get(String)}.
     */
    private static final class TrackingObjectNode extends ObjectNode {
        private static final long serialVersionUID = 1L;

        // Turning a node into text (to log it) walks its whole subtree, which is not the parser
        // reading it.
        private static final ThreadLocal<Boolean> WRITING_TEXT = ThreadLocal.withInitial(() -> false);

        private final Set<String> lookedUp = new LinkedHashSet<>();
        private boolean iterated;

        TrackingObjectNode(Map<String, JsonNode> children) {
            super(JsonNodeFactory.instance, children);
        }

        /** The entries, without counting as iteration by the parser. */
        Set<Map.Entry<String, JsonNode>> children() {
            return _children.entrySet();
        }

        @Override
        public JsonNode get(String propertyName) {
            lookedUp.add(propertyName);
            return super.get(propertyName);
        }

        @Override
        public JsonNode path(String propertyName) {
            lookedUp.add(propertyName);
            return super.path(propertyName);
        }

        @Override
        public JsonNode required(String propertyName) {
            lookedUp.add(propertyName);
            return super.required(propertyName);
        }

        @Override
        public Optional<JsonNode> optional(String propertyName) {
            lookedUp.add(propertyName);
            return super.optional(propertyName);
        }

        @Override
        public Iterator<String> fieldNames() {
            markIterated();
            return super.fieldNames();
        }

        @Override
        public Iterator<Map.Entry<String, JsonNode>> fields() {
            markIterated();
            return super.fields();
        }

        @Override
        public Set<Map.Entry<String, JsonNode>> properties() {
            markIterated();
            return super.properties();
        }

        @Override
        public Iterator<JsonNode> elements() {
            markIterated();
            return super.elements();
        }

        @Override
        public String toString() {
            return asUntrackedText(super::toString);
        }

        @Override
        public String toPrettyString() {
            return asUntrackedText(super::toPrettyString);
        }

        private void markIterated() {
            if (!WRITING_TEXT.get()) {
                iterated = true;
            }
        }

        private static String asUntrackedText(Supplier<String> writer) {
            if (WRITING_TEXT.get()) {
                return writer.get();
            }
            WRITING_TEXT.set(true);
            try {
                return writer.get();
            } finally {
                WRITING_TEXT.remove();
            }
        }
    }

    /** Properties that record the keys looked up in them. */
    private static final class TrackingProperties extends Properties {
        private static final long serialVersionUID = 1L;

        private final transient Set<String> lookedUp = new LinkedHashSet<>();

        @Override
        public boolean containsKey(Object key) {
            if (key instanceof String name) {
                lookedUp.add(name);
            }
            return super.containsKey(key);
        }

        @Override
        public Object get(Object key) {
            if (key instanceof String name) {
                lookedUp.add(name);
            }
            return super.get(key);
        }

        @Override
        public String getProperty(String key) {
            lookedUp.add(key);
            return super.getProperty(key);
        }
    }
}
