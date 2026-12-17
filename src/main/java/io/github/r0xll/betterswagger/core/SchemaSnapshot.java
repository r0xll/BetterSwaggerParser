package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.Iterator;
import java.util.Map;
import java.util.Set;

/**
 * A self-contained, size-capped copy of a schema from an untrusted document that
 * keeps what negative tests, mass-assignment probes and response checks need:
 * {@code type}, {@code format}, {@code nullable}, scalar {@code enum}, numeric and
 * length bounds, {@code readOnly} / {@code writeOnly}, {@code required},
 * {@code properties}, {@code items} and whether extra properties are allowed.
 *
 * <p>Internal {@code $ref}s are resolved through {@link RefResolver}; {@code allOf}
 * members are merged; {@code oneOf} / {@code anyOf} members contribute their
 * properties and mark the object {@code x-open} (a response may hold any of them).
 * Depth, properties per object and total nodes are capped, so a cyclic or huge
 * schema yields a truncated (open) snapshot instead of unbounded work.
 * {@code pattern} is never copied: it is an attacker-supplied regex and nothing
 * here should evaluate it.
 */
public final class SchemaSnapshot {

    /** Marker set on objects whose properties are not fully known (truncated, polymorphic, additionalProperties). */
    public static final String OPEN = "x-open";

    static final int MAX_DEPTH = 8;
    static final int MAX_PROPERTIES = 200;
    static final int MAX_NODES = 4000;
    private static final int MAX_ENUM_VALUES = 100;
    private static final int MAX_TEXT = 256;
    private static final Set<String> TYPES = Set.of("string", "number", "integer", "boolean", "array", "object");
    private static final String[] NUMERIC = {"minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems"};

    private static final JsonNodeFactory NF = JsonNodeFactory.instance;

    private final RefResolver refs;
    private int nodes;

    private SchemaSnapshot(RefResolver refs) {
        this.refs = refs;
    }

    /** Snapshot of {@code schema}, or null when it is missing or not an object. */
    public static ObjectNode of(JsonNode schema, RefResolver refs) {
        if (schema == null || refs == null) {
            return null;
        }
        JsonNode resolved = refs.resolve(schema);
        if (resolved == null || !resolved.isObject()) {
            return null;
        }
        return new SchemaSnapshot(refs).copy(resolved, 0);
    }

    private ObjectNode copy(JsonNode source, int depth) {
        ObjectNode out = NF.objectNode();
        if (++nodes > MAX_NODES || depth > MAX_DEPTH) {
            out.put(OPEN, true);
            return out;
        }
        merge(out, source, depth, 0);
        return out;
    }

    /** Merge another schema for an already-copied node (a property or items repeated across allOf members). */
    private void mergeInto(ObjectNode out, JsonNode source, int depth) {
        if (++nodes > MAX_NODES || depth > MAX_DEPTH) {
            out.put(OPEN, true);
            return;
        }
        merge(out, source, depth, 0);
    }

    /** Merge {@code source} (resolved) into {@code out}; allOf members recurse at the same depth. */
    private void merge(ObjectNode out, JsonNode source, int depth, int allOfDepth) {
        JsonNode s = refs.resolve(source);
        if (s == null || !s.isObject()) {
            return;
        }
        if (s.has("$ref")) { // unresolved (external, cyclic): unknown shape
            out.put(OPEN, true);
            return;
        }
        copyType(out, s);
        JsonNode format = s.get("format");
        if (!out.has("format") && format != null && format.isTextual() && format.asText().length() <= MAX_TEXT) {
            out.put("format", format.asText());
        }
        if (s.path("nullable").asBoolean(false)) {
            out.put("nullable", true);
        }
        ArrayNode enumValues = scalarEnum(s.get("enum"));
        if (enumValues != null && !out.has("enum")) {
            out.set("enum", enumValues);
        }
        for (String key : NUMERIC) {
            JsonNode v = s.get(key);
            if (!out.has(key) && v != null && v.isNumber()) {
                out.set(key, v);
            }
        }
        copyExclusive(out, s, "exclusiveMinimum", "minimum");
        copyExclusive(out, s, "exclusiveMaximum", "maximum");
        for (String flag : new String[]{"readOnly", "writeOnly"}) {
            if (s.path(flag).asBoolean(false)) {
                out.put(flag, true);
            }
        }
        JsonNode required = s.get("required");
        if (required != null && required.isArray()) {
            ArrayNode req = out.has("required") ? (ArrayNode) out.get("required") : out.putArray("required");
            for (JsonNode r : required) {
                if (r.isTextual() && req.size() < MAX_PROPERTIES && r.asText().length() <= MAX_TEXT) {
                    req.add(r.asText());
                }
            }
        }
        JsonNode properties = s.get("properties");
        if (properties != null && properties.isObject()) {
            ObjectNode props = out.has("properties") ? (ObjectNode) out.get("properties") : out.putObject("properties");
            Iterator<Map.Entry<String, JsonNode>> it = properties.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                if (props.size() >= MAX_PROPERTIES || nodes > MAX_NODES) {
                    out.put(OPEN, true);
                    break;
                }
                if (e.getKey().length() <= MAX_TEXT) {
                    JsonNode existing = props.get(e.getKey());
                    if (existing instanceof ObjectNode known) {
                        mergeInto(known, e.getValue(), depth + 1); // allOf members refine the same property
                    } else {
                        props.set(e.getKey(), copy(e.getValue(), depth + 1));
                    }
                }
            }
        }
        JsonNode additional = s.get("additionalProperties");
        if (additional != null && !(additional.isBoolean() && !additional.asBoolean())) {
            out.put(OPEN, true); // a map or "anything goes": extra keys are documented
        } else if (additional != null && !out.has("properties")) {
            out.putObject("properties"); // additionalProperties: false and no properties: no keys allowed
        }
        JsonNode items = s.get("items");
        if (items != null && items.isObject()) {
            if (out.get("items") instanceof ObjectNode known) {
                mergeInto(known, items, depth + 1);
            } else {
                out.set("items", copy(items, depth + 1));
            }
        }
        JsonNode allOf = s.get("allOf");
        if (allOf != null && allOf.isArray()) {
            if (allOfDepth > MAX_DEPTH) {
                out.put(OPEN, true);
            } else {
                for (JsonNode member : allOf) {
                    if (++nodes > MAX_NODES) {
                        out.put(OPEN, true);
                        break;
                    }
                    merge(out, member, depth, allOfDepth + 1);
                }
            }
        }
        for (String key : new String[]{"oneOf", "anyOf"}) {
            JsonNode alternatives = s.get(key);
            if (alternatives != null && alternatives.isArray() && !alternatives.isEmpty()) {
                out.put(OPEN, true);
                ObjectNode union = NF.objectNode();
                for (JsonNode member : alternatives) {
                    if (++nodes > MAX_NODES) {
                        break;
                    }
                    merge(union, member, depth, allOfDepth + 1);
                }
                if (!out.has("type") && union.has("type")) {
                    out.set("type", union.get("type"));
                }
                if (union.has("properties")) {
                    ObjectNode props = out.has("properties") ? (ObjectNode) out.get("properties")
                            : out.putObject("properties");
                    union.get("properties").fields().forEachRemaining(e -> {
                        if (!props.has(e.getKey()) && props.size() < MAX_PROPERTIES) {
                            props.set(e.getKey(), e.getValue());
                        }
                    });
                }
            }
        }
        if (!out.has("type") && out.has("properties")) {
            out.put("type", "object");
        }
    }

    /** {@code type}; an OpenAPI 3.1 type array gives its first non-null entry and {@code nullable} when it lists null. */
    private static void copyType(ObjectNode out, JsonNode s) {
        if (out.has("type")) {
            return;
        }
        JsonNode t = s.get("type");
        if (t != null && t.isTextual() && TYPES.contains(t.asText())) {
            out.put("type", t.asText());
        } else if (t != null && t.isArray()) {
            for (JsonNode entry : t) {
                if (entry.isTextual() && "null".equals(entry.asText())) {
                    out.put("nullable", true);
                } else if (entry.isTextual() && TYPES.contains(entry.asText()) && !out.has("type")) {
                    out.put("type", entry.asText());
                }
            }
        }
    }

    /** OpenAPI 3.0 boolean form (applies to minimum / maximum) or 3.1 numeric form. */
    private static void copyExclusive(ObjectNode out, JsonNode s, String key, String bound) {
        JsonNode v = s.get(key);
        if (v == null || out.has(key)) {
            return;
        }
        if (v.isNumber()) {
            out.set(key, v);
        } else if (v.isBoolean() && v.asBoolean() && s.path(bound).isNumber()) {
            out.set(key, s.get(bound));
        }
    }

    private static ArrayNode scalarEnum(JsonNode node) {
        if (node == null || !node.isArray()) {
            return null;
        }
        ArrayNode out = NF.arrayNode();
        for (JsonNode value : node) {
            if (out.size() >= MAX_ENUM_VALUES) {
                break;
            }
            if (value.isValueNode() && !value.isNull()
                    && (!value.isTextual() || value.asText().length() <= MAX_TEXT)) {
                out.add(value);
            }
        }
        return out.isEmpty() ? null : out;
    }
}
