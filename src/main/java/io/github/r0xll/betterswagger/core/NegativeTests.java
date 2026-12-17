package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Schema-driven negative tests: for each parameter and JSON body property with a
 * documented constraint, one request that breaks it (below {@code minimum}, above
 * {@code maxLength}, a value outside the {@code enum}, a malformed
 * {@code format}, the wrong type, {@code null}, a missing required property).
 * A 5xx answer means unhandled input; a 2xx means the API accepted what its own
 * document forbids. Values are proof-level (no injection payloads); everything is
 * bounded so a large document cannot produce an unbounded number of requests.
 */
public final class NegativeTests {

    /** One mutated request: {@code label} says what was broken, e.g. {@code age: below minimum 0 (-1)}. */
    public record Mutant(String label, Endpoint endpoint) { }

    public static final int DEFAULT_PER_ENDPOINT = 40;
    static final int MAX_BODY_FIELDS = 40;
    static final int MAX_FIELD_DEPTH = 3;
    static final int MAX_OVERLONG = 10_000;

    private static final JsonNodeFactory NF = JsonNodeFactory.instance;
    private static final ObjectMapper JSON = new ObjectMapper();

    static {
        JSON.getFactory().setStreamReadConstraints(StreamReadConstraints.builder()
                .maxNestingDepth(SpecLoader.MAX_NESTING_DEPTH).build());
    }

    private NegativeTests() { }

    /** Violation of one constraint: a label and the offending value. */
    record Violation(String label, JsonNode value) { }

    public static List<Mutant> generate(Endpoint endpoint, int maxPerEndpoint) {
        List<Mutant> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        int cap = Math.max(1, maxPerEndpoint);

        // Parameters (values travel as text).
        for (Param p : endpoint.parameters()) {
            if (!p.included()) {
                continue;
            }
            // Parameters without a documented schema (Postman, WSDL, WCF) have nothing to break but presence.
            for (Violation v : violations(p.constraintsNode(), true)) {
                String text = v.value().isTextual() ? v.value().asText() : v.value().toString();
                add(out, seen, cap, p.name() + ": " + v.label(), endpoint.withParameters(replace(endpoint, p, text)));
            }
            if (p.required() && p.in() != Param.Location.PATH) {
                List<Param> without = new ArrayList<>(endpoint.parameters());
                without.remove(p);
                add(out, seen, cap, p.name() + ": required, left out", endpoint.withParameters(without));
            }
        }

        // JSON body properties.
        ObjectNode schema = endpoint.requestSchemaNode();
        JsonNode body = parseObject(endpoint);
        if (schema != null && body != null) {
            add(out, seen, cap, "body: empty object", endpoint.withRequestBody("{}", endpoint.requestContentType()));
            add(out, seen, cap, "body: array instead of object",
                    endpoint.withRequestBody("[]", endpoint.requestContentType()));
            List<String[]> fields = new ArrayList<>();
            collectFields(schema, "", 0, fields);
            for (String[] field : fields) {
                String pointer = field[0];
                JsonNode fieldSchema = at(schema, pointer);
                if (fieldSchema == null) {
                    continue;
                }
                String name = pointer.substring(1).replace('/', '.');
                for (Violation v : violations((ObjectNode) fieldSchema, false)) {
                    ObjectNode mutated = body.deepCopy();
                    if (set(mutated, pointer, v.value())) {
                        add(out, seen, cap, name + ": " + v.label(), withBody(endpoint, mutated));
                    }
                }
                if ("required".equals(field[1])) {
                    ObjectNode mutated = body.deepCopy();
                    if (remove(mutated, pointer)) {
                        add(out, seen, cap, name + ": required, left out", withBody(endpoint, mutated));
                    }
                }
            }
        }
        return out;
    }

    /** The values that break {@code schema}; {@code asText} for parameters (no JSON types on the wire). */
    static List<Violation> violations(ObjectNode schema, boolean asText) {
        List<Violation> out = new ArrayList<>();
        if (schema == null) {
            return out;
        }
        String type = schema.path("type").asText("string");
        JsonNode enumValues = schema.get("enum");
        if (enumValues != null && enumValues.isArray() && !enumValues.isEmpty()) {
            out.add(new Violation("not in enum", NF.textNode("bsp_invalid_enum")));
        }
        switch (type) {
            case "integer", "number" -> numberViolations(schema, type, asText, out);
            case "boolean" -> out.add(new Violation("not a boolean", NF.textNode("notabool")));
            case "array" -> {
                if (!asText) {
                    out.add(new Violation("object instead of array", NF.objectNode()));
                    if (schema.path("minItems").asInt(0) > 0) {
                        out.add(new Violation("below minItems " + schema.get("minItems").asInt(), NF.arrayNode()));
                    }
                    int max = schema.path("maxItems").asInt(-1);
                    if (max >= 0 && max < 1000) {
                        ArrayNode many = NF.arrayNode();
                        JsonNode item = sampleFor(schema.get("items"));
                        for (int i = 0; i <= max; i++) {
                            many.add(item);
                        }
                        out.add(new Violation("above maxItems " + max, many));
                    }
                }
            }
            case "object" -> {
                if (!asText) {
                    out.add(new Violation("string instead of object", NF.textNode("bsp")));
                }
            }
            default -> stringViolations(schema, asText, out);
        }
        if (!asText && !schema.path("nullable").asBoolean(false)) {
            out.add(new Violation("null", NF.nullNode()));
        }
        return out;
    }

    private static void numberViolations(ObjectNode schema, String type, boolean asText, List<Violation> out) {
        out.add(new Violation("not a number", NF.textNode("abc")));
        BigDecimal min = decimal(schema.get("minimum"));
        BigDecimal exMin = decimal(schema.get("exclusiveMinimum"));
        BigDecimal max = decimal(schema.get("maximum"));
        BigDecimal exMax = decimal(schema.get("exclusiveMaximum"));
        BigDecimal step = "integer".equals(type) ? BigDecimal.ONE : new BigDecimal("0.01");
        if (exMin != null) {
            out.add(new Violation("at exclusiveMinimum " + plain(exMin), number(exMin, asText)));
        } else if (min != null) {
            out.add(new Violation("below minimum " + plain(min), number(min.subtract(step), asText)));
        } else {
            out.add(new Violation("negative", number(BigDecimal.ONE.negate(), asText)));
        }
        if (exMax != null) {
            out.add(new Violation("at exclusiveMaximum " + plain(exMax), number(exMax, asText)));
        } else if (max != null) {
            out.add(new Violation("above maximum " + plain(max), number(max.add(step), asText)));
        } else if ("integer".equals(type)) {
            String format = schema.path("format").asText("");
            BigDecimal overflow = "int64".equals(format) ? new BigDecimal("9223372036854775808")
                    : new BigDecimal("2147483648");
            out.add(new Violation(("int64".equals(format) ? "int64" : "int32") + " overflow",
                    number(overflow, asText)));
        }
        if ("integer".equals(type)) {
            out.add(new Violation("decimal for an integer", number(new BigDecimal("1.5"), asText)));
        }
    }

    private static void stringViolations(ObjectNode schema, boolean asText, List<Violation> out) {
        if (!asText) {
            out.add(new Violation("number instead of string", NF.numberNode(12345)));
        }
        int minLength = schema.path("minLength").asInt(0);
        if (minLength > 0) {
            out.add(new Violation("below minLength " + minLength, NF.textNode("a".repeat(minLength - 1))));
        }
        int maxLength = schema.path("maxLength").asInt(-1);
        if (maxLength >= 0 && maxLength < MAX_OVERLONG) {
            out.add(new Violation("above maxLength " + maxLength, NF.textNode("A".repeat(maxLength + 1))));
        } else if (maxLength < 0 && !schema.has("enum") && !schema.has("format")) {
            out.add(new Violation("overlong (" + MAX_OVERLONG + " chars)", NF.textNode("A".repeat(MAX_OVERLONG))));
        }
        String format = schema.path("format").asText("").toLowerCase(Locale.ROOT);
        String bad = switch (format) {
            case "email" -> "not-an-email";
            case "uuid" -> "not-a-uuid";
            case "date" -> "2024-13-45";
            case "date-time" -> "2024-13-45T25:61:00Z";
            case "uri", "url" -> "not a uri";
            case "ipv4" -> "999.999.999.999";
            case "ipv6" -> "not:an:ipv6";
            case "byte" -> "***not-base64***";
            case "int32", "int64" -> "abc";
            default -> null;
        };
        if (bad != null) {
            out.add(new Violation("invalid " + format, NF.textNode(bad)));
        }
    }

    private static BigDecimal decimal(JsonNode n) {
        return n != null && n.isNumber() ? n.decimalValue() : null;
    }

    private static String plain(BigDecimal d) {
        return d.stripTrailingZeros().toPlainString();
    }

    private static JsonNode number(BigDecimal d, boolean asText) {
        return asText ? NF.textNode(plain(d)) : NF.numberNode(d.stripTrailingZeros());
    }

    private static JsonNode sampleFor(JsonNode itemSchema) {
        String t = itemSchema == null ? "string" : itemSchema.path("type").asText("string");
        return switch (t) {
            case "integer", "number" -> NF.numberNode(1);
            case "boolean" -> NF.booleanNode(true);
            case "object" -> NF.objectNode();
            default -> NF.textNode("a");
        };
    }

    // ---- Body helpers ------------------------------------------------------------

    private static JsonNode parseObject(Endpoint endpoint) {
        if (!endpoint.hasBody() || endpoint.requestContentType() == null
                || !endpoint.requestContentType().toLowerCase(Locale.ROOT).contains("json")) {
            return null;
        }
        try {
            JsonNode n = JSON.readTree(endpoint.requestBody());
            return n != null && n.isObject() ? n : null;
        } catch (Exception e) {
            return null;
        }
    }

    /** JSON pointers of scalar-ish properties (and nested objects' properties), with "required" marks. */
    private static void collectFields(JsonNode schema, String prefix, int depth, List<String[]> out) {
        JsonNode props = schema.get("properties");
        if (props == null || depth >= MAX_FIELD_DEPTH) {
            return;
        }
        Set<String> required = new LinkedHashSet<>();
        schema.path("required").forEach(r -> required.add(r.asText()));
        Iterator<Map.Entry<String, JsonNode>> it = props.fields();
        while (it.hasNext() && out.size() < MAX_BODY_FIELDS) {
            Map.Entry<String, JsonNode> e = it.next();
            if (e.getValue().path("readOnly").asBoolean(false)) {
                continue; // not part of a request
            }
            String pointer = prefix + "/" + escape(e.getKey());
            out.add(new String[]{pointer, required.contains(e.getKey()) ? "required" : ""});
            if ("object".equals(e.getValue().path("type").asText())) {
                collectFields(e.getValue(), pointer, depth + 1, out);
            }
        }
    }

    private static JsonNode at(JsonNode schema, String pointer) {
        JsonNode cur = schema;
        for (String seg : pointer.substring(1).split("/")) {
            cur = cur.path("properties").get(unescape(seg));
            if (cur == null) {
                return null;
            }
        }
        return cur.isObject() ? cur : null;
    }

    /** Set the value at {@code pointer}, creating intermediate objects; false if a parent is not an object. */
    private static boolean set(ObjectNode root, String pointer, JsonNode value) {
        String[] segs = pointer.substring(1).split("/");
        ObjectNode cur = root;
        for (int i = 0; i < segs.length - 1; i++) {
            String key = unescape(segs[i]);
            JsonNode next = cur.get(key);
            if (next == null) {
                next = cur.putObject(key);
            }
            if (!next.isObject()) {
                return false;
            }
            cur = (ObjectNode) next;
        }
        cur.set(unescape(segs[segs.length - 1]), value);
        return true;
    }

    private static boolean remove(ObjectNode root, String pointer) {
        String[] segs = pointer.substring(1).split("/");
        JsonNode cur = root;
        for (int i = 0; i < segs.length - 1; i++) {
            cur = cur.get(unescape(segs[i]));
            if (cur == null || !cur.isObject()) {
                return false;
            }
        }
        return ((ObjectNode) cur).remove(unescape(segs[segs.length - 1])) != null;
    }

    private static String escape(String key) {
        return key.replace("~", "~0").replace("/", "~1");
    }

    private static String unescape(String seg) {
        return seg.replace("~1", "/").replace("~0", "~");
    }

    private static Endpoint withBody(Endpoint endpoint, JsonNode body) {
        return endpoint.withRequestBody(body.toString(), endpoint.requestContentType());
    }

    private static List<Param> replace(Endpoint endpoint, Param target, String value) {
        List<Param> out = new ArrayList<>(endpoint.parameters().size());
        for (Param p : endpoint.parameters()) {
            out.add(p == target ? p.withExampleValue(value) : p);
        }
        return out;
    }

    private static void add(List<Mutant> out, Set<String> seen, int cap, String label, Endpoint endpoint) {
        if (out.size() >= cap) {
            return;
        }
        String key = endpoint.parameters().stream().map(p -> p.name() + "=" + p.exampleValue()).toList()
                + "|" + endpoint.requestBody();
        if (seen.add(key)) {
            out.add(new Mutant(label, endpoint));
        }
    }
}
