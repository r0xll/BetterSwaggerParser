package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Mass-assignment probes (OWASP API3:2023, BOPLA): the JSON request body plus
 * properties the client should not be able to set — {@code readOnly} properties of
 * the request schema, properties that only appear in the resource's response schema
 * (e.g. {@code role}, {@code balance}, {@code ownerId}) and a short list of common
 * privilege fields. Each added value is chosen to be recognisable, so
 * {@link #reflected} can tell when the response echoes it back.
 */
public final class MassAssignment {

    /** A probe request: {@code fields} were added to the body with {@code values}. */
    public record Probe(Endpoint endpoint, Map<String, JsonNode> values, Map<String, String> origin) {
        public String label() {
            return "mass assignment: " + String.join(", ", values.keySet());
        }
    }

    static final int MAX_FIELDS = 30;
    private static final Set<String> WRITE_METHODS = Set.of("POST", "PUT", "PATCH");
    private static final List<String> COMMON = List.of("role", "roles", "isAdmin", "admin", "permissions",
            "scope", "verified", "emailVerified", "approved", "status", "ownerId", "userId", "accountId",
            "tenantId", "organizationId", "balance", "credit", "plan", "tier", "price", "discount");
    private static final List<String> PRIVILEGED = List.of("admin", "administrator", "root", "superuser", "owner",
            "staff", "system", "approved", "verified", "active", "enterprise", "premium", "unlimited");

    private static final JsonNodeFactory NF = JsonNodeFactory.instance;
    private static final ObjectMapper JSON = new ObjectMapper();

    static {
        JSON.getFactory().setStreamReadConstraints(StreamReadConstraints.builder()
                .maxNestingDepth(SpecLoader.MAX_NESTING_DEPTH).maxDocumentLength(2 * 1024 * 1024).build());
    }

    private MassAssignment() { }

    /**
     * The probe for {@code endpoint}, or null when it does not write a JSON object.
     * {@code all} is the whole document, used to find the resource's GET response.
     */
    public static Probe build(Endpoint endpoint, List<Endpoint> all, boolean includeCommon) {
        if (!WRITE_METHODS.contains(endpoint.method().toUpperCase(Locale.ROOT)) || !endpoint.hasBody()
                || endpoint.requestContentType() == null
                || !endpoint.requestContentType().toLowerCase(Locale.ROOT).contains("json")) {
            return null;
        }
        ObjectNode body;
        try {
            JsonNode parsed = JSON.readTree(endpoint.requestBody());
            if (parsed == null || !parsed.isObject()) {
                return null;
            }
            body = (ObjectNode) parsed;
        } catch (Exception e) {
            return null;
        }
        ObjectNode request = endpoint.requestSchemaNode();
        JsonNode requestProps = request == null ? NF.objectNode() : request.path("properties");

        Map<String, JsonNode> candidates = new LinkedHashMap<>(); // name -> schema (may be empty)
        Map<String, String> origin = new LinkedHashMap<>();
        // 1. Documented as read-only in the request schema.
        requestProps.fields().forEachRemaining(e -> {
            if (e.getValue().path("readOnly").asBoolean(false)) {
                candidates.putIfAbsent(e.getKey(), e.getValue());
                origin.putIfAbsent(e.getKey(), "readOnly");
            }
        });
        // 2. Only in response schemas (this operation's and the resource's GET).
        for (ObjectNode response : responseSchemas(endpoint, all)) {
            response.path("properties").fields().forEachRemaining(e -> {
                if (!requestProps.has(e.getKey())) {
                    candidates.putIfAbsent(e.getKey(), e.getValue());
                    origin.putIfAbsent(e.getKey(), "response only");
                }
            });
        }
        // 3. Common privilege fields.
        if (includeCommon) {
            for (String name : COMMON) {
                if (!requestProps.has(name)) {
                    candidates.putIfAbsent(name, NF.objectNode());
                    origin.putIfAbsent(name, "guessed");
                }
            }
        }

        Map<String, JsonNode> values = new LinkedHashMap<>();
        Map<String, String> kept = new LinkedHashMap<>();
        for (Map.Entry<String, JsonNode> e : candidates.entrySet()) {
            if (values.size() >= MAX_FIELDS) {
                break;
            }
            if (body.has(e.getKey()) && !"readOnly".equals(origin.get(e.getKey()))) {
                continue; // a documented request field; readOnly ones get the probe value instead
            }
            JsonNode value = valueFor(e.getKey(), e.getValue());
            if (value != null) {
                values.put(e.getKey(), value);
                kept.put(e.getKey(), origin.get(e.getKey()));
            }
        }
        if (values.isEmpty()) {
            return null;
        }
        ObjectNode probeBody = body.deepCopy();
        values.forEach(probeBody::set);
        return new Probe(endpoint.withRequestBody(probeBody.toString(), endpoint.requestContentType()),
                values, kept);
    }

    /** Fields of the probe that the JSON response echoes back with the injected value (top level or one wrapper deep). */
    public static List<String> reflected(Probe probe, byte[] responseBody) {
        List<String> out = new ArrayList<>();
        if (responseBody == null || responseBody.length == 0 || responseBody.length > 2 * 1024 * 1024) {
            return out;
        }
        JsonNode json;
        try {
            json = JSON.readTree(new String(responseBody, StandardCharsets.UTF_8));
        } catch (Exception e) {
            return out;
        }
        List<JsonNode> objects = new ArrayList<>();
        if (json != null && json.isObject()) {
            objects.add(json);
            json.fields().forEachRemaining(e -> {
                if (e.getValue().isObject()) {
                    objects.add(e.getValue()); // {"data": {...}}
                }
            });
        }
        for (Map.Entry<String, JsonNode> e : probe.values().entrySet()) {
            for (JsonNode o : objects) {
                JsonNode echoed = o.get(e.getKey());
                if (echoed != null && same(echoed, e.getValue())) {
                    out.add(e.getKey() + "=" + abbreviate(e.getValue().isTextual() ? e.getValue().asText()
                            : e.getValue().toString()));
                    break;
                }
            }
        }
        return out;
    }

    private static boolean same(JsonNode a, JsonNode b) {
        if (a.isNumber() && b.isNumber()) {
            return a.decimalValue().compareTo(b.decimalValue()) == 0;
        }
        if (a.isTextual() && b.isTextual()) {
            return a.asText().equalsIgnoreCase(b.asText());
        }
        return a.equals(b);
    }

    private static List<ObjectNode> responseSchemas(Endpoint endpoint, List<Endpoint> all) {
        List<ObjectNode> out = new ArrayList<>();
        ObjectNode own = ResponseValidator.schemaFor(endpoint, endpoint.method().equalsIgnoreCase("POST") ? 201 : 200);
        if (own == null) {
            own = ResponseValidator.schemaFor(endpoint, 200);
        }
        if (own != null) {
            out.add(own);
        }
        String path = endpoint.path();
        for (Endpoint other : all == null ? List.<Endpoint>of() : all) {
            if (!"GET".equalsIgnoreCase(other.method())) {
                continue;
            }
            // PUT/PATCH /users/{id} -> GET /users/{id}; POST /users -> GET /users/{id}
            boolean sameResource = other.path().equals(path)
                    || (other.path().startsWith(path.endsWith("/") ? path : path + "/")
                        && other.path().substring(path.length()).matches("/?\\{[^/{}]+}/?"));
            if (sameResource) {
                ObjectNode s = ResponseValidator.schemaFor(other, 200);
                if (s != null && s.path("type").asText("object").equals("object")) {
                    out.add(s);
                }
            }
        }
        return out;
    }

    /** A recognisable value for {@code name}; null for nested objects (left alone). */
    static JsonNode valueFor(String name, JsonNode schema) {
        String lower = name.toLowerCase(Locale.ROOT);
        JsonNode enumValues = schema.get("enum");
        if (enumValues != null && enumValues.isArray() && !enumValues.isEmpty()) {
            for (String p : PRIVILEGED) {
                for (JsonNode v : enumValues) {
                    if (v.isTextual() && v.asText().equalsIgnoreCase(p)) {
                        return v;
                    }
                }
            }
            return enumValues.get(enumValues.size() - 1);
        }
        String type = schema.path("type").asText("");
        if (type.isEmpty()) {
            type = guessType(name);
        }
        String format = schema.path("format").asText("");
        return switch (type) {
            case "boolean" -> NF.booleanNode(true);
            case "integer", "number" -> NF.numberNode(lower.endsWith("id") ? 1
                    : lower.matches(".*(balance|credit|amount|limit|quota).*") ? 999999
                    : lower.matches(".*(price|cost|fee|discount).*") ? 0 : 1);
            case "array" -> NF.arrayNode().add(lower.contains("perm") || lower.contains("scope")
                    ? NF.textNode("*") : NF.textNode("admin"));
            case "object" -> null;
            default -> {
                if ("uuid".equals(format)) {
                    yield NF.textNode("00000000-0000-0000-0000-000000000001");
                }
                if (format.startsWith("date")) {
                    yield NF.textNode("date".equals(format) ? "2000-01-01" : "2000-01-01T00:00:00Z");
                }
                if (lower.endsWith("id")) {
                    yield NF.textNode("1");
                }
                if (lower.contains("role") || lower.contains("admin") || lower.contains("group")) {
                    yield NF.textNode("admin");
                }
                if (lower.contains("plan") || lower.contains("tier")) {
                    yield NF.textNode("enterprise");
                }
                if (lower.contains("status") || lower.contains("state")) {
                    yield NF.textNode("approved");
                }
                yield NF.textNode("bsp-mass-assign");
            }
        };
    }

    private static String guessType(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.equals("admin") || name.matches("(?:is|has)[A-Z_].*")
                || lower.matches(".*(verified|approved|enabled)$")) {
            return "boolean";
        }
        if (lower.equals("roles") || lower.equals("permissions") || lower.equals("scopes")) {
            return "array";
        }
        if (lower.matches(".*(balance|credit|price|discount|amount|limit|quota)$")) {
            return "number";
        }
        return "string";
    }

    private static String abbreviate(String s) {
        return s.length() <= 60 ? s : s.substring(0, 60) + "...";
    }
}
