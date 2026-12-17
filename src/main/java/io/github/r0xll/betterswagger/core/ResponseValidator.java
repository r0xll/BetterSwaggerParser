package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Compares a JSON response with the operation's documented response schema
 * ({@link SchemaSnapshot}). The main interest is data the document does not
 * promise (OWASP API3:2023, excessive data exposure): undocumented properties,
 * especially ones named like secrets, and {@code writeOnly} properties (e.g. a
 * password) coming back. Type, enum and required-property mismatches are reported
 * too. Bodies are parsed with tight limits and the walk is bounded, so any
 * response is safe to check.
 */
public final class ResponseValidator {

    public enum Kind {
        WRITE_ONLY_RETURNED("write-only property returned"),
        UNDOCUMENTED("undocumented property"),
        TYPE("wrong type"),
        ENUM("value not in enum"),
        MISSING("required property missing");

        private final String label;

        Kind(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /** One mismatch; {@code path} is a JSON path such as {@code $.items[0].owner.email}. */
    public record Issue(Kind kind, String path, boolean sensitive, String detail) { }

    public record Report(List<Issue> issues, boolean truncated) {
        public static final Report NONE = new Report(List.of(), false);

        public boolean isEmpty() {
            return issues.isEmpty();
        }

        public long count(Kind kind) {
            return issues.stream().filter(i -> i.kind() == kind).count();
        }

        /** True when a write-only or secret-looking undocumented property came back. */
        public boolean exposure() {
            return issues.stream().anyMatch(i -> i.kind() == Kind.WRITE_ONLY_RETURNED
                    || (i.kind() == Kind.UNDOCUMENTED && i.sensitive()));
        }

        /** One line for a table cell, e.g. {@code schema: 3 undocumented (password), 1 wrong type}. */
        public String summary() {
            if (issues.isEmpty()) {
                return "";
            }
            List<String> parts = new ArrayList<>();
            for (Kind k : Kind.values()) {
                long n = count(k);
                if (n == 0) {
                    continue;
                }
                String part = n + " " + k.label();
                List<String> named = issues.stream()
                        .filter(i -> i.kind() == k && (i.sensitive() || k == Kind.WRITE_ONLY_RETURNED))
                        .map(i -> lastSegment(i.path())).distinct().limit(3).toList();
                if (!named.isEmpty()) {
                    part += " (" + String.join(", ", named) + ")";
                }
                parts.add(part);
            }
            return "schema: " + String.join(", ", parts) + (truncated ? ", ..." : "");
        }
    }

    static final int MAX_BODY_BYTES = 2 * 1024 * 1024;
    static final int MAX_ISSUES = 50;
    static final int MAX_VISITS = 20_000;
    static final int MAX_DEPTH = 32;

    private static final ObjectMapper JSON = new ObjectMapper();

    static {
        JSON.getFactory().setStreamReadConstraints(StreamReadConstraints.builder()
                .maxNestingDepth(64).maxDocumentLength(MAX_BODY_BYTES).maxStringLength(MAX_BODY_BYTES).build());
    }

    /** Name tokens that suggest a secret or sensitive personal data. */
    private static final Set<String> SENSITIVE_TOKENS = Set.of("password", "passwd", "pwd", "passcode", "secret",
            "token", "apikey", "ssn", "cvv", "cvc", "pin", "hash", "salt", "otp", "totp", "mfa", "seed",
            "privatekey", "creditcard", "cardnumber", "iban", "dob", "birthdate", "credential", "credentials");
    private static final String[] SENSITIVE_PHRASES = {"apikey", "privatekey", "creditcard", "cardnumber",
            "socialsecurity", "accesstoken", "refreshtoken", "secretkey", "passwordhash", "dateofbirth"};

    private final List<Issue> issues = new ArrayList<>();
    private int visits;
    private boolean truncated;

    private ResponseValidator() { }

    /** The documented schema for a status: exact code, then {@code 2XX}-style range, then {@code default}. */
    public static ObjectNode schemaFor(Endpoint endpoint, int status) {
        if (endpoint == null || status < 100) {
            return null;
        }
        Map<String, ObjectNode> schemas = endpoint.responseSchemaNodes();
        ObjectNode s = schemas.get(Integer.toString(status));
        if (s == null) {
            s = schemas.get((status / 100) + "XX");
        }
        if (s == null) {
            s = schemas.get("DEFAULT");
        }
        return s;
    }

    /** Parse and check a response body; NONE when there is no schema or the body is not JSON / too large. */
    public static Report check(Endpoint endpoint, int status, byte[] body) {
        ObjectNode schema = schemaFor(endpoint, status);
        if (schema == null || body == null || body.length == 0 || body.length > MAX_BODY_BYTES) {
            return Report.NONE;
        }
        JsonNode json;
        try {
            json = JSON.readTree(new String(body, StandardCharsets.UTF_8));
        } catch (Exception e) {
            return Report.NONE; // not JSON (or over a limit): nothing to compare
        }
        return validate(json, schema);
    }

    /** Validate an already-parsed document against a snapshot. */
    public static Report validate(JsonNode value, ObjectNode schema) {
        if (value == null || schema == null) {
            return Report.NONE;
        }
        ResponseValidator v = new ResponseValidator();
        v.walk(value, schema, "$", 0);
        return new Report(List.copyOf(v.issues), v.truncated);
    }

    private void walk(JsonNode value, JsonNode schema, String path, int depth) {
        if (truncated || schema == null || !schema.isObject()) {
            return;
        }
        if (++visits > MAX_VISITS || depth > MAX_DEPTH) {
            truncated = true;
            return;
        }
        if (value.isNull()) {
            if (schema.has("type") && !schema.path("nullable").asBoolean(false)) {
                add(Kind.TYPE, path, false, "null, expected " + schema.get("type").asText());
            }
            return;
        }
        String type = schema.path("type").asText("");
        if (!type.isEmpty() && !matchesType(value, type)) {
            add(Kind.TYPE, path, false, kindOf(value) + ", expected " + type);
            return;
        }
        JsonNode enumValues = schema.get("enum");
        if (enumValues != null && value.isValueNode() && !contains(enumValues, value)) {
            add(Kind.ENUM, path, false, abbreviate(value.asText()));
        }
        if (value.isObject()) {
            JsonNode props = schema.get("properties");
            boolean open = schema.path(SchemaSnapshot.OPEN).asBoolean(false) || props == null;
            JsonNode required = schema.get("required");
            if (required != null) {
                for (JsonNode r : required) {
                    if (!value.has(r.asText())) {
                        add(Kind.MISSING, path + "." + r.asText(), false, "");
                    }
                }
            }
            Iterator<Map.Entry<String, JsonNode>> it = value.fields();
            while (it.hasNext() && !truncated) {
                Map.Entry<String, JsonNode> e = it.next();
                String child = path + "." + e.getKey();
                JsonNode childSchema = props == null ? null : props.get(e.getKey());
                if (childSchema == null) {
                    if (!open) {
                        add(Kind.UNDOCUMENTED, child, sensitive(e.getKey()), "");
                    }
                    continue;
                }
                if (childSchema.path("writeOnly").asBoolean(false)) {
                    add(Kind.WRITE_ONLY_RETURNED, child, true, "");
                }
                walk(e.getValue(), childSchema, child, depth + 1);
            }
        } else if (value.isArray() && schema.get("items") != null) {
            JsonNode items = schema.get("items");
            // Every item is checked (a key may appear only in item 300); the visit budget bounds
            // the work and marks the report truncated if it runs out.
            int n = 0;
            for (JsonNode item : value) {
                if (truncated) {
                    break;
                }
                walk(item, items, path + "[" + n + "]", depth + 1);
                n++;
            }
        }
    }

    private void add(Kind kind, String path, boolean sensitive, String detail) {
        if (issues.size() >= MAX_ISSUES) {
            truncated = true;
            return;
        }
        // The same undocumented key in every array item is one finding, not fifty.
        String generic = path.replaceAll("\\[\\d+]", "[]");
        for (Issue i : issues) {
            if (i.kind() == kind && i.path().replaceAll("\\[\\d+]", "[]").equals(generic)) {
                return;
            }
        }
        issues.add(new Issue(kind, abbreviate(path), sensitive, detail));
    }

    /** True when a property name looks like a secret or sensitive personal data. */
    public static boolean sensitive(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        String spaced = name.replaceAll("([a-z0-9])([A-Z])", "$1 $2").toLowerCase(Locale.ROOT);
        if (spaced.matches(".*\\b(page|next|prev|previous|continuation|cursor|sync|csrf|xsrf)\\b.*")) {
            return false; // pagination cursors and anti-CSRF tokens are expected in responses
        }
        for (String token : spaced.split("[^a-z0-9]+")) {
            if (SENSITIVE_TOKENS.contains(token)) {
                return true;
            }
        }
        String joined = spaced.replaceAll("[^a-z0-9]", "");
        for (String phrase : SENSITIVE_PHRASES) {
            if (joined.contains(phrase)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesType(JsonNode v, String type) {
        return switch (type) {
            case "string" -> v.isTextual();
            case "integer" -> v.isIntegralNumber() || (v.isNumber() && v.asDouble() == Math.rint(v.asDouble()));
            case "number" -> v.isNumber();
            case "boolean" -> v.isBoolean();
            case "array" -> v.isArray();
            case "object" -> v.isObject();
            default -> true;
        };
    }

    private static String kindOf(JsonNode v) {
        if (v.isTextual()) return "string";
        if (v.isIntegralNumber()) return "integer";
        if (v.isNumber()) return "number";
        if (v.isBoolean()) return "boolean";
        if (v.isArray()) return "array";
        if (v.isObject()) return "object";
        return "value";
    }

    private static boolean contains(JsonNode enumValues, JsonNode value) {
        for (JsonNode e : enumValues) {
            if (e.equals(value) || (e.isNumber() && value.isNumber() && e.asDouble() == value.asDouble())) {
                return true;
            }
        }
        return false;
    }

    private static String lastSegment(String path) {
        int dot = path.lastIndexOf('.');
        return dot < 0 ? path : path.substring(dot + 1);
    }

    private static String abbreviate(String s) {
        return s.length() <= 200 ? s : s.substring(0, 200) + "...";
    }
}
