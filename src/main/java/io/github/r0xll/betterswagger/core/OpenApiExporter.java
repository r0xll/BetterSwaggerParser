package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Serializes a parsed {@link ApiSpec} (optionally a chosen subset of its
 * endpoints) back out as a self-contained OpenAPI 3.0.3 JSON document.
 *
 * <p>The output is a normalized, minimal definition built from this extension's
 * own model, so a Swagger 2.0 input is emitted as OpenAPI 3.0 and a filtered
 * selection becomes a smaller definition. The primary use is feeding the result
 * into Burp's "Import API definition" API scan: it carries the operations
 * (method + path), parameters, request-body media types with example values, and
 * the declared security schemes, with {@code servers} pinned to the base URL the
 * user chose in the UI.
 *
 * <p>This is a lossy export by design. Parameters keep a sanitized copy of their
 * original schema ({@code type}, {@code format}, {@code enum}, array
 * {@code items}; see {@link SchemaSanitizer}) with an example typed to match.
 * Request-body schemas are not reconstructed from the source document; they are
 * inferred from the generated example instead. That is enough for Burp to
 * enumerate and exercise each operation.
 */
public final class OpenApiExporter {

    private final ObjectMapper mapper = new ObjectMapper();
    private final JsonNodeFactory nf = JsonNodeFactory.instance;

    /**
     * An exported document, and how many endpoints were left out because OpenAPI
     * allows only one operation per method and path (e.g. the operations of a SOAP
     * port, which all share one POST address, or repeated Postman requests).
     */
    public record Export(String json, int skippedDuplicates) { }

    /** @return a pretty-printed OpenAPI 3.0.3 JSON document (see {@link #export}) */
    public String toJson(ApiSpec spec, String baseUrl, List<Endpoint> endpoints) {
        return export(spec, baseUrl, endpoints).json();
    }

    /**
     * @param spec      the parsed spec (used for title/version)
     * @param baseUrl   the server URL to pin in {@code servers} (may be blank)
     * @param endpoints the operations to include (e.g. the user's selection, or
     *                  all of {@code spec.endpoints()}); the first endpoint for a
     *                  given method and path wins
     */
    public Export export(ApiSpec spec, String baseUrl, List<Endpoint> endpoints) {
        ObjectNode root = nf.objectNode();
        root.put("openapi", "3.0.3");

        ObjectNode info = root.putObject("info");
        info.put("title", spec == null || spec.title().isBlank() ? "Exported API" : spec.title());
        info.put("version", "1.0.0");

        if (baseUrl != null && !baseUrl.isBlank()) {
            ArrayNode servers = root.putArray("servers");
            servers.addObject().put("url", baseUrl.trim());
        }

        // Collect security schemes referenced by the exported operations so we can
        // declare them once under components and reference them per operation.
        Map<String, SecurityRequirement> schemes = new LinkedHashMap<>();

        ObjectNode paths = root.putObject("paths");
        int skipped = 0;
        for (Endpoint endpoint : endpoints) {
            ObjectNode pathItem = paths.has(endpoint.path())
                    ? (ObjectNode) paths.get(endpoint.path())
                    : paths.putObject(endpoint.path());
            String method = endpoint.method().toLowerCase(Locale.ROOT);
            if (pathItem.has(method)) {
                skipped++; // never silently overwrite an earlier operation
                continue;
            }
            pathItem.set(method, operation(endpoint, schemes));
        }

        if (!schemes.isEmpty()) {
            ObjectNode securitySchemes = root.putObject("components").putObject("securitySchemes");
            for (SecurityRequirement sr : schemes.values()) {
                securitySchemes.set(sr.schemeName(), securityScheme(sr));
            }
        }

        try {
            return new Export(mapper.writerWithDefaultPrettyPrinter().writeValueAsString(root), skipped);
        } catch (JsonProcessingException e) {
            // Serializing a tree we just built should never fail; surface it clearly.
            throw new SpecException("Could not serialize OpenAPI document: " + e.getMessage(), e);
        }
    }

    private ObjectNode operation(Endpoint endpoint, Map<String, SecurityRequirement> schemes) {
        ObjectNode operation = nf.objectNode();
        if (!endpoint.summary().isBlank()) {
            operation.put("summary", endpoint.summary());
        }

        ArrayNode parameters = nf.arrayNode();
        for (Param param : endpoint.parameters()) {
            String in = switch (param.in()) {
                case QUERY -> "query";
                case HEADER -> "header";
                case PATH -> "path";
                case COOKIE -> "cookie";
                case FORM -> null; // folded into the request body, not a parameter
            };
            if (in == null || ("header".equals(in) && OMITTED_HEADERS.contains(param.name().toLowerCase(Locale.ROOT)))) {
                continue;
            }
            ObjectNode p = nf.objectNode();
            p.put("name", param.name());
            p.put("in", in);
            // OpenAPI requires path parameters to be required.
            p.put("required", param.required() || param.in() == Param.Location.PATH);
            putSchemaAndExample(p, param);
            parameters.add(p);
        }
        if (!parameters.isEmpty()) {
            operation.set("parameters", parameters);
        }

        if (endpoint.hasBody()) {
            String contentType = endpoint.requestContentType() == null
                    ? "application/json" : endpoint.requestContentType();
            JsonNode example = bodyExample(endpoint.requestBody(), contentType);
            ObjectNode media = nf.objectNode();
            // A media type object needs a schema, or Burp's API scanner reports an
            // "unknown schema type" and cannot exercise the body. Infer one from the
            // example value so the body has a concrete, scannable type.
            media.set("schema", schemaFor(example, 0));
            if (!example.isNull()) {
                media.set("example", example);
            }
            operation.putObject("requestBody").putObject("content").set(contentType, media);
        }

        if (!endpoint.security().isEmpty()) {
            ArrayNode security = operation.putArray("security");
            for (SecurityRequirement sr : endpoint.security()) {
                schemes.putIfAbsent(sr.schemeName(), sr);
                // An empty scope array references the scheme without scopes.
                security.addObject().putArray(sr.schemeName());
            }
        }

        // An operation object must always have a responses field to be valid.
        operation.putObject("responses").putObject("default").put("description", "Response");
        return operation;
    }

    /**
     * Header parameters left out of the export. OpenAPI 3.0 says Accept, Content-Type
     * and Authorization header parameters are ignored anyway; leaving them (and the
     * cookie headers) out also keeps credentials, such as a token resolved from a
     * Postman environment, from being written into the exported file.
     */
    private static final java.util.Set<String> OMITTED_HEADERS =
            java.util.Set.of("accept", "content-type", "authorization", "proxy-authorization", "cookie");

    private static final Pattern INTEGER = Pattern.compile("-?\\d{1,38}");

    /**
     * Emit the parameter's real (sanitized) schema and an example typed to match
     * it, so an integer ID is exported as {@code 1337}, not {@code "1337"}. A value
     * that does not fit the declared type or enum (e.g. an alphanumeric ID supplied
     * for a parameter the spec calls integer) downgrades that parameter to a plain
     * string schema, so the exported example never contradicts its schema. An
     * empty value the user set explicitly ({@code name=}) is exported as well,
     * since that is what the request sends; an empty generated value just means
     * no example could be produced, so the schema is kept and no example emitted.
     */
    private void putSchemaAndExample(ObjectNode p, Param param) {
        ObjectNode schema = param.schema();
        String value = param.exampleValue();
        if (value.isBlank() && !param.hasUserValue()) {
            p.set("schema", schema);
            return;
        }
        JsonNode typed = typedValue(value, schema.path("type").asText("string"));
        if (typed == null || !inEnum(typed, schema.get("enum"))) {
            schema = SchemaSanitizer.stringSchema();
            typed = nf.textNode(value);
        }
        p.set("schema", schema);
        p.set("example", typed);
    }

    /** {@code value} as a JSON value of {@code type}, or null if it does not fit. */
    private JsonNode typedValue(String value, String type) {
        switch (type) {
            case "integer":
                return INTEGER.matcher(value).matches() ? nf.numberNode(new BigInteger(value)) : null;
            case "number":
                if (value.length() > 64) {
                    return null;
                }
                try {
                    return nf.numberNode(new BigDecimal(value));
                } catch (NumberFormatException e) {
                    return null;
                }
            case "boolean":
                return "true".equals(value) || "false".equals(value)
                        ? nf.booleanNode(Boolean.parseBoolean(value)) : null;
            case "array":
            case "object":
                try {
                    JsonNode parsed = mapper.readTree(value);
                    boolean fits = parsed != null
                            && ("array".equals(type) ? parsed.isArray() : parsed.isObject());
                    return fits ? parsed : null;
                } catch (JsonProcessingException e) {
                    return null;
                }
            default:
                return nf.textNode(value);
        }
    }

    private static boolean inEnum(JsonNode value, JsonNode enumValues) {
        if (enumValues == null || !enumValues.isArray()) {
            return true;
        }
        if (!value.isValueNode()) {
            return false;
        }
        for (JsonNode allowed : enumValues) {
            if (allowed.asText().equals(value.asText())) {
                return true;
            }
        }
        return false;
    }

    /** Embed a JSON body as structured JSON, otherwise as a raw string. */
    private JsonNode bodyExample(String body, String contentType) {
        if (body == null) {
            return nf.nullNode();
        }
        if (contentType.toLowerCase(Locale.ROOT).contains("json")) {
            try {
                return mapper.readTree(body);
            } catch (JsonProcessingException ignored) {
                // Fall through to a string example.
            }
        }
        return nf.textNode(body);
    }

    /** Max nesting depth for inferred body schemas (matches ExampleGenerator). */
    private static final int MAX_SCHEMA_DEPTH = 15;

    /**
     * Infer a minimal OpenAPI 3.0 schema from an example value, so every exported
     * request body declares a concrete type. Objects and arrays recurse (bounded by
     * {@link #MAX_SCHEMA_DEPTH}); anything null, untyped or too deeply nested falls
     * back to {@code string} so a typeless schema &mdash; which the scanner rejects
     * as an "unknown schema type" &mdash; is never produced.
     */
    private ObjectNode schemaFor(JsonNode value, int depth) {
        ObjectNode schema = nf.objectNode();
        if (value == null || value.isNull() || depth > MAX_SCHEMA_DEPTH) {
            schema.put("type", "string");
            return schema;
        }
        if (value.isObject()) {
            schema.put("type", "object");
            ObjectNode properties = nf.objectNode();
            var fields = value.fields();
            while (fields.hasNext()) {
                var entry = fields.next();
                properties.set(entry.getKey(), schemaFor(entry.getValue(), depth + 1));
            }
            schema.set("properties", properties);
        } else if (value.isArray()) {
            schema.put("type", "array");
            JsonNode first = value.size() > 0 ? value.get(0) : null;
            schema.set("items", first == null ? nf.objectNode() : schemaFor(first, depth + 1));
        } else if (value.isBoolean()) {
            schema.put("type", "boolean");
        } else if (value.isIntegralNumber()) {
            schema.put("type", "integer");
        } else if (value.isNumber()) {
            schema.put("type", "number");
        } else {
            schema.put("type", "string");
        }
        return schema;
    }

    private ObjectNode securityScheme(SecurityRequirement sr) {
        ObjectNode scheme = nf.objectNode();
        String placeholder = sr.placeholderValue() == null ? "" : sr.placeholderValue();
        if (sr.kind() == SecurityRequirement.Kind.HEADER
                && "Authorization".equalsIgnoreCase(sr.parameterName())) {
            if (placeholder.startsWith("Bearer")) {
                scheme.put("type", "http");
                scheme.put("scheme", "bearer");
                return scheme;
            }
            if (placeholder.startsWith("Basic")) {
                scheme.put("type", "http");
                scheme.put("scheme", "basic");
                return scheme;
            }
        }
        // Everything else maps cleanly to an API-key scheme.
        scheme.put("type", "apiKey");
        scheme.put("name", sr.parameterName());
        scheme.put("in", switch (sr.kind()) {
            case QUERY -> "query";
            case COOKIE -> "cookie";
            case HEADER -> "header";
        });
        return scheme;
    }
}
