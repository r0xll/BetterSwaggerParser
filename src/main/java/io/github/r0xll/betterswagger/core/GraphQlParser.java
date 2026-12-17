package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A GraphQL introspection result ({@code {"data":{"__schema":...}}}) as one POST
 * per query and mutation field. Each request carries a named operation with every
 * argument as a variable (examples by type, input objects filled in) and a
 * selection set of scalar fields, so it runs as-is and variables can be edited
 * like JSON body values. Names are validated against the GraphQL grammar before
 * they are written into a query, so a hostile schema cannot inject query text.
 */
public final class GraphQlParser {

    static final int MAX_OPERATIONS = 2000;
    static final int MAX_SELECTION_FIELDS = 25;
    static final int MAX_SELECTION_DEPTH = 2;
    static final int MAX_INPUT_DEPTH = 3;
    static final int MAX_TYPE_DEPTH = 10;
    private static final Pattern NAME = Pattern.compile("[_A-Za-z][_0-9A-Za-z]{0,127}");
    private static final JsonNodeFactory NF = JsonNodeFactory.instance;

    private final Map<String, JsonNode> types = new HashMap<>();

    private GraphQlParser() { }

    public static boolean isIntrospection(JsonNode root) {
        return schemaOf(root) != null;
    }

    private static JsonNode schemaOf(JsonNode root) {
        if (root == null) {
            return null;
        }
        JsonNode s = root.path("data").path("__schema");
        if (!s.isObject()) {
            s = root.path("__schema");
        }
        return s.isObject() && s.path("types").isArray() ? s : null;
    }

    public static ParseResult parse(JsonNode root, String sourceUrl) {
        return new GraphQlParser().run(root, sourceUrl);
    }

    private ParseResult run(JsonNode root, String sourceUrl) {
        JsonNode schema = schemaOf(root);
        if (schema == null) {
            throw new SpecException("Not a GraphQL introspection result.");
        }
        for (JsonNode t : schema.get("types")) {
            String name = t.path("name").asText("");
            if (NAME.matcher(name).matches()) {
                types.put(name, t);
            }
        }
        List<String> warnings = new ArrayList<>();
        String path = "/graphql";
        List<String> baseUrls = new ArrayList<>();
        if (sourceUrl != null && sourceUrl.matches("(?i)https?://.+")) {
            java.util.regex.Matcher m = Pattern.compile("(?i)^(https?://[^/?#\\s]+)(/[^?#]*)?").matcher(sourceUrl);
            if (m.find()) {
                baseUrls.add(m.group(1));
                String p = m.group(2);
                if (p != null && p.length() > 1 && !p.toLowerCase(Locale.ROOT).endsWith(".json")) {
                    path = p; // the introspection was fetched from the endpoint itself
                }
            }
        }
        if (path.equals("/graphql")) {
            warnings.add("Requests go to /graphql; change the paths' prefix or base URL if the endpoint lives "
                    + "elsewhere (e.g. /api/graphql).");
        }

        List<Endpoint> endpoints = new ArrayList<>();
        int skipped = 0;
        for (String kind : new String[]{"query", "mutation"}) {
            String typeName = schema.path(kind + "Type").path("name").asText("");
            JsonNode type = types.get(typeName);
            if (type == null) {
                continue;
            }
            for (JsonNode field : type.path("fields")) {
                if (endpoints.size() >= MAX_OPERATIONS) {
                    warnings.add("Only the first " + MAX_OPERATIONS + " operations were imported.");
                    break;
                }
                Endpoint ep = operation(kind, field, path);
                if (ep == null) {
                    skipped++;
                } else {
                    endpoints.add(ep);
                }
            }
        }
        if (schema.path("subscriptionType").path("name").isTextual()) {
            warnings.add("Subscriptions are not imported (they need a WebSocket).");
        }
        if (skipped > 0) {
            warnings.add(skipped + " field(s) with names that are not valid GraphQL were skipped.");
        }
        if (endpoints.isEmpty()) {
            throw new SpecException("The schema has no query or mutation fields.");
        }
        warnings.add("Introspection is enabled on this endpoint: report it if the API is not meant to be public "
                + "(GraphQL introspection exposure, CWE-200).");
        return new ParseResult(new ApiSpec(ApiSpec.Version.GRAPHQL, "GraphQL API", baseUrls, endpoints), warnings);
    }

    private Endpoint operation(String kind, JsonNode field, String path) {
        String name = field.path("name").asText("");
        if (!NAME.matcher(name).matches()) {
            return null;
        }
        StringBuilder defs = new StringBuilder();
        StringBuilder args = new StringBuilder();
        ObjectNode variables = NF.objectNode();
        for (JsonNode arg : field.path("args")) {
            String argName = arg.path("name").asText("");
            String typeRef = typeRef(arg.path("type"), 0);
            if (!NAME.matcher(argName).matches() || typeRef == null) {
                return null;
            }
            defs.append(defs.length() == 0 ? "" : ", ").append('$').append(argName).append(": ").append(typeRef);
            args.append(args.length() == 0 ? "" : ", ").append(argName).append(": $").append(argName);
            variables.set(argName, example(arg.path("type"), 0));
        }
        String opName = Character.toUpperCase(name.charAt(0)) + name.substring(1);
        String selection = selection(arg(field.path("type")), 0);
        String query = kind + " " + opName + (defs.length() == 0 ? "" : "(" + defs + ")") + " { " + name
                + (args.length() == 0 ? "" : "(" + args + ")") + selection + " }";
        ObjectNode body = NF.objectNode();
        body.put("query", query);
        body.set("variables", variables);
        body.put("operationName", opName);
        String summary = kind + " " + name;
        return new Endpoint("POST", path, summary, List.of(), List.of(), body.toString(), "application/json")
                .withDeprecated(field.path("isDeprecated").asBoolean(false));
    }

    /** {@code [Int!]!}-style type reference, or null when malformed. */
    private static String typeRef(JsonNode t, int depth) {
        if (depth > MAX_TYPE_DEPTH || t == null || !t.isObject()) {
            return null;
        }
        String kind = t.path("kind").asText("");
        if (kind.equals("NON_NULL")) {
            String inner = typeRef(t.path("ofType"), depth + 1);
            return inner == null ? null : inner + "!";
        }
        if (kind.equals("LIST")) {
            String inner = typeRef(t.path("ofType"), depth + 1);
            return inner == null ? null : "[" + inner + "]";
        }
        String name = t.path("name").asText("");
        return NAME.matcher(name).matches() ? name : null;
    }

    /** The named type under NON_NULL / LIST wrappers. */
    private JsonNode arg(JsonNode t) {
        JsonNode cur = t;
        for (int i = 0; i < MAX_TYPE_DEPTH && cur != null && cur.isObject(); i++) {
            String kind = cur.path("kind").asText("");
            if (!kind.equals("NON_NULL") && !kind.equals("LIST")) {
                return types.getOrDefault(cur.path("name").asText(""), cur);
            }
            cur = cur.get("ofType");
        }
        return null;
    }

    private JsonNode example(JsonNode t, int depth) {
        if (t == null || !t.isObject() || depth > MAX_TYPE_DEPTH) {
            return NF.nullNode();
        }
        String kind = t.path("kind").asText("");
        if (kind.equals("NON_NULL")) {
            return example(t.path("ofType"), depth + 1);
        }
        if (kind.equals("LIST")) {
            ArrayNode a = NF.arrayNode();
            a.add(example(t.path("ofType"), depth + 1));
            return a;
        }
        JsonNode named = types.getOrDefault(t.path("name").asText(""), t);
        String name = named.path("name").asText("");
        switch (named.path("kind").asText(kind)) {
            case "ENUM" -> {
                JsonNode first = named.path("enumValues").path(0).path("name");
                return first.isTextual() ? NF.textNode(first.asText()) : NF.textNode("VALUE");
            }
            case "INPUT_OBJECT" -> {
                ObjectNode o = NF.objectNode();
                if (depth >= MAX_INPUT_DEPTH * 3) {
                    return o;
                }
                int n = 0;
                for (JsonNode f : named.path("inputFields")) {
                    String fname = f.path("name").asText("");
                    if (NAME.matcher(fname).matches() && n++ < 50) {
                        o.set(fname, example(f.path("type"), depth + 3));
                    }
                }
                return o;
            }
            default -> {
                return switch (name) {
                    case "Int" -> NF.numberNode(1);
                    case "Float" -> NF.numberNode(1.5);
                    case "Boolean" -> NF.booleanNode(true);
                    case "ID" -> NF.textNode("1");
                    default -> NF.textNode("string");
                };
            }
        }
    }

    /** {@code { a b c { x } }} for object types, {@code { __typename }} for unions; "" for scalars. */
    private String selection(JsonNode type, int depth) {
        if (type == null) {
            return "";
        }
        String kind = type.path("kind").asText("");
        if (kind.equals("UNION")) {
            return " { __typename }";
        }
        if (!kind.equals("OBJECT") && !kind.equals("INTERFACE")) {
            return "";
        }
        List<String> parts = new ArrayList<>();
        for (JsonNode f : type.path("fields")) {
            if (parts.size() >= MAX_SELECTION_FIELDS) {
                break;
            }
            String fname = f.path("name").asText("");
            if (!NAME.matcher(fname).matches() || hasRequiredArgs(f)) {
                continue;
            }
            JsonNode ft = arg(f.path("type"));
            String fk = ft == null ? "" : ft.path("kind").asText("");
            if (fk.equals("SCALAR") || fk.equals("ENUM")) {
                parts.add(fname);
            } else if (depth + 1 < MAX_SELECTION_DEPTH && (fk.equals("OBJECT") || fk.equals("INTERFACE"))) {
                String nested = selection(ft, depth + 1);
                if (!nested.equals(" { __typename }")) {
                    parts.add(fname + nested);
                }
            }
        }
        return parts.isEmpty() ? " { __typename }" : " { " + String.join(" ", parts) + " }";
    }

    private static boolean hasRequiredArgs(JsonNode field) {
        for (JsonNode a : field.path("args")) {
            if ("NON_NULL".equals(a.path("type").path("kind").asText("")) && !a.has("defaultValue")
                    || "NON_NULL".equals(a.path("type").path("kind").asText("")) && a.path("defaultValue").isNull()) {
                return true;
            }
        }
        return false;
    }
}
