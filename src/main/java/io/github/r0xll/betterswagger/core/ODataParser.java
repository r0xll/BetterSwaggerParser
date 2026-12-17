package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * OData service metadata ({@code $metadata}, CSDL / EDMX, OData v2, v3 and v4).
 * Each entity set gets list, get-by-key, create, update and delete requests (plus
 * navigation properties), singletons a GET, and function / action imports their
 * calls. Entity properties become a JSON body with a request schema (types,
 * {@code MaxLength}, non-nullable as required, store-generated keys as readOnly),
 * so negative tests and mass-assignment probes work on OData too. Elements are
 * matched by local name, so every CSDL namespace version is accepted; the document
 * is parsed by {@link SafeXml}.
 */
public final class ODataParser {

    static final int MAX_ENTITY_SETS = 1000;
    static final int MAX_NAVIGATION = 10;
    static final int MAX_PROPERTIES = 200;
    static final int MAX_COMPLEX_DEPTH = 3;
    private static final Pattern NAME = Pattern.compile("[_A-Za-z][_A-Za-z0-9.]{0,127}");
    private static final JsonNodeFactory NF = JsonNodeFactory.instance;
    private static final String[] QUERY_OPTIONS = {"$filter", "$select", "$expand", "$orderby", "$top", "$skip"};

    private final Map<String, Element> entityTypes = new HashMap<>();
    private final Map<String, Element> complexTypes = new HashMap<>();
    private final Map<String, Element> functions = new HashMap<>();
    private final Map<String, Element> actions = new HashMap<>();
    private final List<String> warnings = new ArrayList<>();
    private boolean v4;

    private ODataParser() { }

    static boolean isEdmx(Element root) {
        return "Edmx".equals(local(root));
    }

    public static ParseResult parse(Document doc, String sourceUrl) {
        return new ODataParser().run(doc, sourceUrl);
    }

    private ParseResult run(Document doc, String sourceUrl) {
        Element root = doc.getDocumentElement();
        v4 = root.getAttribute("Version").startsWith("4");
        List<Element> schemas = new ArrayList<>();
        collect(root, "Schema", schemas, 0);
        Element container = null;
        for (Element schema : schemas) {
            String ns = schema.getAttribute("Namespace");
            String alias = schema.getAttribute("Alias");
            for (Element e : children(schema)) {
                String name = e.getAttribute("Name");
                switch (local(e)) {
                    case "EntityType" -> register(entityTypes, ns, alias, name, e);
                    case "ComplexType" -> register(complexTypes, ns, alias, name, e);
                    case "Function" -> register(functions, ns, alias, name, e);
                    case "Action" -> register(actions, ns, alias, name, e);
                    case "EntityContainer" -> {
                        if (container == null || "true".equalsIgnoreCase(attr(e, "IsDefaultEntityContainer"))) {
                            container = e;
                        }
                    }
                    default -> { }
                }
            }
        }
        if (container == null) {
            throw new SpecException("The OData metadata has no EntityContainer.");
        }

        List<Endpoint> endpoints = new ArrayList<>();
        int sets = 0;
        for (Element e : children(container)) {
            String name = e.getAttribute("Name");
            if (!NAME.matcher(name).matches()) {
                continue;
            }
            switch (local(e)) {
                case "EntitySet" -> {
                    if (sets++ < MAX_ENTITY_SETS) {
                        entitySet(name, entityTypes.get(e.getAttribute("EntityType")), endpoints);
                    }
                }
                case "Singleton" -> endpoints.add(new Endpoint("GET", "/" + name, name, List.of(), List.of(),
                        null, null));
                case "FunctionImport" -> functionImport(e, endpoints);
                case "ActionImport" -> actionImport(e, endpoints);
                default -> { }
            }
        }
        if (sets > MAX_ENTITY_SETS) {
            warnings.add("Only the first " + MAX_ENTITY_SETS + " entity sets were imported.");
        }
        if (endpoints.isEmpty()) {
            throw new SpecException("The OData metadata declares no entity sets or operations.");
        }
        List<String> baseUrls = new ArrayList<>();
        if (sourceUrl != null && sourceUrl.matches("(?i)https?://.+")) {
            baseUrls.add(sourceUrl.replaceAll("(?i)/\\$metadata.*$", "").replaceAll("[?#].*$", ""));
        } else {
            warnings.add("Enter the service root (the URL before /$metadata) as the base URL.");
        }
        String title = "OData service (" + (v4 ? "v4" : "v2/v3") + ")";
        return new ParseResult(new ApiSpec(ApiSpec.Version.ODATA, title, baseUrls, endpoints), warnings);
    }

    private void entitySet(String set, Element type, List<Endpoint> out) {
        if (type == null) {
            out.add(new Endpoint("GET", "/" + set, set, queryOptions(), List.of(), null, null));
            return;
        }
        List<Param> keyParams = new ArrayList<>();
        String keyPath = keyPath(type, keyParams);
        ObjectNode schema = NF.objectNode();
        ObjectNode body = bodyFor(type, schema, 0);
        String json = body.toString();
        String entity = "/" + set + keyPath;
        out.add(new Endpoint("GET", "/" + set, "List " + set, queryOptions(), List.of(), null, null));
        out.add(new Endpoint("GET", entity, "Get " + set, keyParams, List.of(), null, null));
        out.add(new Endpoint("POST", "/" + set, "Create " + set, List.of(), List.of(), json, "application/json")
                .withSchemas(schema, Map.of()));
        out.add(new Endpoint(v4 ? "PATCH" : "MERGE", entity, "Update " + set, keyParams, List.of(), json,
                "application/json").withSchemas(schema, Map.of()));
        out.add(new Endpoint("DELETE", entity, "Delete " + set, keyParams, List.of(), null, null));
        int nav = 0;
        for (Element p : children(type)) {
            if ("NavigationProperty".equals(local(p)) && nav < MAX_NAVIGATION && NAME.matcher(p.getAttribute("Name")).matches()) {
                nav++;
                out.add(new Endpoint("GET", entity + "/" + p.getAttribute("Name"),
                        set + " " + p.getAttribute("Name"), keyParams, List.of(), null, null));
            }
        }
    }

    /** {@code ({Id})}, {@code ('{Code}')} or {@code (A={A},B='{B}')}; key properties become path parameters. */
    private String keyPath(Element type, List<Param> params) {
        // Keys and property types may be declared on a base type (BaseType="NS.Base").
        List<String> keys = new ArrayList<>();
        Map<String, String> types = new HashMap<>();
        Element t = type;
        for (int depth = 0; t != null && depth <= MAX_COMPLEX_DEPTH; depth++) {
            for (Element c : children(t)) {
                if ("Key".equals(local(c)) && keys.isEmpty()) {
                    for (Element ref : children(c)) {
                        String n = ref.getAttribute("Name");
                        if (NAME.matcher(n).matches() && !n.contains(".")) {
                            keys.add(n);
                        }
                    }
                } else if ("Property".equals(local(c))) {
                    types.putIfAbsent(c.getAttribute("Name"), c.getAttribute("Type"));
                }
            }
            Element base = entityTypes.get(t.getAttribute("BaseType"));
            t = base == t ? null : base;
        }
        if (keys.isEmpty()) {
            params.add(new Param("key", Param.Location.PATH, true, "1"));
            return "({key})";
        }
        List<String> parts = new ArrayList<>();
        for (String k : keys) {
            String edm = types.getOrDefault(k, "Edm.String");
            boolean quoted = edm.equals("Edm.String") || (!v4 && edm.equals("Edm.DateTime"));
            String value = quoted ? "'{" + k + "}'" : (!v4 && edm.equals("Edm.Guid") ? "guid'{" + k + "}'" : "{" + k + "}");
            parts.add(keys.size() == 1 ? value : k + "=" + value);
            params.add(new Param(k, Param.Location.PATH, true, keyExample(edm)));
        }
        return "(" + String.join(",", parts) + ")";
    }

    private ObjectNode bodyFor(Element type, ObjectNode schema, int depth) {
        ObjectNode body = NF.objectNode();
        schema.put("type", "object");
        ObjectNode props = schema.putObject("properties");
        ArrayNode required = NF.arrayNode();
        int n = 0;
        // Base type properties first (BaseType="NS.Person").
        Element base = entityTypes.get(type.getAttribute("BaseType"));
        if (base != null && depth < MAX_COMPLEX_DEPTH && base != type) {
            ObjectNode baseSchema = NF.objectNode();
            body.setAll(bodyFor(base, baseSchema, depth + 1));
            props.setAll((ObjectNode) baseSchema.path("properties"));
            baseSchema.path("required").forEach(required::add);
        }
        for (Element p : children(type)) {
            if (!"Property".equals(local(p)) || n++ >= MAX_PROPERTIES) {
                continue;
            }
            String name = p.getAttribute("Name");
            if (!NAME.matcher(name).matches() || name.contains(".")) {
                continue;
            }
            ObjectNode ps = props.putObject(name);
            body.set(name, value(p.getAttribute("Type"), ps, depth));
            String max = p.getAttribute("MaxLength");
            if (max.matches("\\d{1,9}")) {
                ps.put("maxLength", Integer.parseInt(max));
            }
            if ("false".equalsIgnoreCase(p.getAttribute("Nullable"))) {
                required.add(name);
            } else {
                ps.put("nullable", true);
            }
            String generated = attr(p, "StoreGeneratedPattern");
            if ("Identity".equalsIgnoreCase(generated) || "Computed".equalsIgnoreCase(generated) || computed(p)) {
                ps.put("readOnly", true);
            }
        }
        if (!required.isEmpty()) {
            schema.set("required", required);
        }
        return body;
    }

    /** v4 {@code <Annotation Term="Org.OData.Core.V1.Computed"/>} (or Core.Computed / Immutable keys). */
    private static boolean computed(Element property) {
        for (Element a : children(property)) {
            String term = a.getAttribute("Term");
            if ("Annotation".equals(local(a)) && (term.endsWith("Core.V1.Computed") || term.endsWith("Core.Computed"))
                    && !"false".equalsIgnoreCase(a.getAttribute("Bool"))) {
                return true;
            }
        }
        return false;
    }

    private JsonNode value(String edm, ObjectNode schema, int depth) {
        String t = edm == null ? "" : edm.trim();
        if (t.startsWith("Collection(") && t.endsWith(")")) {
            schema.put("type", "array");
            ArrayNode a = NF.arrayNode();
            a.add(value(t.substring(11, t.length() - 1), schema.putObject("items"), depth + 1));
            return a;
        }
        Element complex = complexTypes.get(t);
        if (complex != null) {
            if (depth >= MAX_COMPLEX_DEPTH) {
                schema.put("type", "object");
                return NF.objectNode();
            }
            return bodyFor(complex, schema, depth + 1);
        }
        switch (t) {
            case "Edm.Int16", "Edm.Int32", "Edm.Byte", "Edm.SByte" -> {
                schema.put("type", "integer");
                schema.put("format", "int32");
                return NF.numberNode(1);
            }
            case "Edm.Int64" -> {
                schema.put("type", v4 ? "integer" : "string"); // v2 JSON serialises Int64 as a string
                if (v4) {
                    schema.put("format", "int64");
                }
                return v4 ? NF.numberNode(1) : NF.textNode("1");
            }
            case "Edm.Decimal", "Edm.Double", "Edm.Single" -> {
                schema.put("type", "number");
                return NF.numberNode(1.5);
            }
            case "Edm.Boolean" -> {
                schema.put("type", "boolean");
                return NF.booleanNode(true);
            }
            case "Edm.Guid" -> {
                schema.put("type", "string");
                schema.put("format", "uuid");
                return NF.textNode("00000000-0000-0000-0000-000000000001");
            }
            case "Edm.DateTimeOffset", "Edm.DateTime" -> {
                schema.put("type", "string");
                schema.put("format", "date-time");
                return NF.textNode(v4 ? "2024-01-01T00:00:00Z" : "2024-01-01T00:00:00");
            }
            case "Edm.Date" -> {
                schema.put("type", "string");
                schema.put("format", "date");
                return NF.textNode("2024-01-01");
            }
            default -> {
                schema.put("type", "string");
                return NF.textNode("string");
            }
        }
    }

    private void functionImport(Element e, List<Endpoint> out) {
        String name = e.getAttribute("Name");
        Element function = functions.get(e.getAttribute("Function"));
        List<Param> params = new ArrayList<>();
        if (v4 && function != null) {
            // GET /Name(a={a},b='{b}')
            List<String> parts = new ArrayList<>();
            for (Element p : children(function)) {
                String pn = p.getAttribute("Name");
                if ("Parameter".equals(local(p)) && NAME.matcher(pn).matches() && !pn.contains(".")) {
                    boolean quoted = "Edm.String".equals(p.getAttribute("Type"));
                    parts.add(pn + "=" + (quoted ? "'{" + pn + "}'" : "{" + pn + "}"));
                    params.add(new Param(pn, Param.Location.PATH, true, keyExample(p.getAttribute("Type"))));
                }
            }
            out.add(new Endpoint("GET", "/" + name + "(" + String.join(",", parts) + ")", name, params, List.of(),
                    null, null));
            return;
        }
        // v2 / v3: parameters in the query string, method from m:HttpMethod (GET by default).
        String method = attr(e, "HttpMethod");
        method = method.isEmpty() ? "GET" : method.toUpperCase(Locale.ROOT);
        if (!method.matches("[A-Z]{1,20}")) {
            method = "GET";
        }
        for (Element p : children(e)) {
            String pn = p.getAttribute("Name");
            if ("Parameter".equals(local(p)) && NAME.matcher(pn).matches()) {
                String type = p.getAttribute("Type");
                String example = keyExample(type);
                params.add(new Param(pn, Param.Location.QUERY, true,
                        "Edm.String".equals(type) ? "'" + example + "'" : example));
            }
        }
        out.add(new Endpoint(method, "/" + name, name, params, List.of(), null, null));
    }

    private void actionImport(Element e, List<Endpoint> out) {
        String name = e.getAttribute("Name");
        Element action = actions.get(e.getAttribute("Action"));
        ObjectNode body = NF.objectNode();
        ObjectNode schema = NF.objectNode();
        schema.put("type", "object");
        ObjectNode props = schema.putObject("properties");
        if (action != null) {
            for (Element p : children(action)) {
                String pn = p.getAttribute("Name");
                if ("Parameter".equals(local(p)) && NAME.matcher(pn).matches() && !pn.contains(".")) {
                    body.set(pn, value(p.getAttribute("Type"), props.putObject(pn), 0));
                }
            }
        }
        out.add(new Endpoint("POST", "/" + name, name, List.of(), List.of(), body.toString(), "application/json")
                .withSchemas(schema, Map.of()));
    }

    private List<Param> queryOptions() {
        List<Param> out = new ArrayList<>();
        for (String o : QUERY_OPTIONS) {
            out.add(Param.documented(o, Param.Location.QUERY, o.equals("$top") ? "10" : ""));
        }
        out.add(Param.documented(v4 ? "$count" : "$inlinecount", Param.Location.QUERY, v4 ? "true" : "allpages"));
        return out;
    }

    private static String keyExample(String edm) {
        return switch (edm == null ? "" : edm) {
            case "Edm.Guid" -> "00000000-0000-0000-0000-000000000001";
            case "Edm.String" -> "A";
            case "Edm.Boolean" -> "true";
            case "Edm.DateTimeOffset" -> "2024-01-01T00:00:00Z";
            case "Edm.DateTime" -> "2024-01-01T00:00:00";
            default -> "1";
        };
    }

    private static void register(Map<String, Element> map, String ns, String alias, String name, Element e) {
        if (!NAME.matcher(name).matches()) {
            return;
        }
        map.putIfAbsent(name, e);
        if (!ns.isEmpty()) {
            map.putIfAbsent(ns + "." + name, e);
        }
        if (!alias.isEmpty()) {
            map.putIfAbsent(alias + "." + name, e);
        }
    }

    private static void collect(Element e, String local, List<Element> out, int depth) {
        if (depth > 6) {
            return;
        }
        for (Element c : children(e)) {
            if (local.equals(local(c))) {
                out.add(c);
            } else {
                collect(c, local, out, depth + 1);
            }
        }
    }

    private static List<Element> children(Element e) {
        List<Element> out = new ArrayList<>();
        for (Node n = e.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element c) {
                out.add(c);
            }
        }
        return out;
    }

    private static String local(Node n) {
        String l = n.getLocalName();
        if (l == null) {
            l = n.getNodeName();
            int colon = l.indexOf(':');
            l = colon >= 0 ? l.substring(colon + 1) : l;
        }
        return l;
    }

    /** An attribute by local name, whatever its namespace prefix ({@code m:HttpMethod}, {@code annotation:...}). */
    private static String attr(Element e, String localName) {
        var attrs = e.getAttributes();
        for (int i = 0; i < attrs.getLength(); i++) {
            Node a = attrs.item(i);
            if (localName.equals(local(a))) {
                return a.getNodeValue();
            }
        }
        return "";
    }

}
