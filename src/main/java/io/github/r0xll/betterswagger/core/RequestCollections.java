package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Imports recorded or saved requests: HAR captures (browser dev tools, Burp,
 * ZAP, mitmproxy), Insomnia v4 exports and Bruno JSON collection exports.
 * Insomnia / Bruno variables ({@code {{name}}}, {@code {{ _.name }}}) are resolved
 * from the export's environments; template tags and scripts are never run.
 * All input is untrusted and handled through {@link RequestSet}'s caps.
 */
public final class RequestCollections {

    private static final int MAX_DEPTH = 32;
    private static final int MAX_VARIABLES = 2000;
    private static final Pattern VAR = Pattern.compile("\\{\\{\\s*(?:_\\.)?([A-Za-z0-9_.\\-]{1,200})\\s*}}");
    private static final Pattern LEADING_VAR = Pattern.compile("^\\{\\{[^{}]{1,200}}}");
    private static final Set<String> SKIPPED_RESOURCE_TYPES = Set.of("document", "script", "stylesheet", "image",
            "font", "media", "manifest", "texttrack", "websocket", "eventsource", "ping", "preflight");

    private RequestCollections() { }

    // ---- Detection --------------------------------------------------------------

    public static boolean isHar(JsonNode root) {
        return root != null && root.path("log").path("entries").isArray();
    }

    public static boolean isInsomnia(JsonNode root) {
        return root != null && "export".equals(root.path("_type").asText(""))
                && root.path("resources").isArray();
    }

    public static boolean isBruno(JsonNode root) {
        if (root == null || !root.path("items").isArray() || root.has("info")) {
            return false; // Postman collections have "info"
        }
        if (root.has("brunoConfig")) {
            return true;
        }
        for (JsonNode item : root.get("items")) {
            String type = item.path("type").asText("");
            if (type.equals("http-request") || type.equals("graphql-request") || type.equals("folder")) {
                return true;
            }
        }
        return false;
    }

    // ---- HAR -------------------------------------------------------------------------

    /** A HAR capture: one endpoint per distinct method and path; static files and page loads are skipped. */
    public static ParseResult parseHar(JsonNode root) {
        RequestSet set = new RequestSet(true);
        int staticFiles = 0;
        for (JsonNode entry : root.path("log").path("entries")) {
            JsonNode req = entry.path("request");
            String url = req.path("url").asText("");
            String resourceType = entry.path("_resourceType").asText("").toLowerCase(Locale.ROOT);
            if (SKIPPED_RESOURCE_TYPES.contains(resourceType) || Coverage.isStatic(pathOf(url))) {
                staticFiles++;
                continue;
            }
            List<String[]> headers = new ArrayList<>();
            boolean preflight = false;
            for (JsonNode h : req.path("headers")) {
                headers.add(new String[]{h.path("name").asText(""), h.path("value").asText("")});
                preflight |= h.path("name").asText("").equalsIgnoreCase("access-control-request-method");
            }
            if (preflight && "OPTIONS".equalsIgnoreCase(req.path("method").asText(""))) {
                staticFiles++; // CORS preflight: the browser's, not the API's
                continue;
            }
            JsonNode post = req.path("postData");
            String body = post.path("text").isTextual() ? post.get("text").asText() : null;
            String contentType = post.path("mimeType").asText("");
            if ((body == null || body.isEmpty()) && post.path("params").isArray() && !post.get("params").isEmpty()) {
                List<String> pairs = new ArrayList<>();
                for (JsonNode p : post.get("params")) {
                    pairs.add(form(p.path("name").asText("")) + "=" + form(p.path("value").asText("")));
                }
                body = String.join("&", pairs);
                if (contentType.isEmpty()) {
                    contentType = "application/x-www-form-urlencoded";
                }
            }
            set.add("", req.path("method").asText("GET"), url, headers, body, contentType);
        }
        if (staticFiles > 0) {
            set.warn(staticFiles + " page load(s), static file(s) and CORS preflight(s) were skipped.");
        }
        String creator = root.path("log").path("creator").path("name").asText("");
        return set.result(ApiSpec.Version.HAR, creator.isEmpty() ? "HAR capture" : "HAR capture (" + creator + ")");
    }

    // ---- Insomnia v4 -------------------------------------------------------------------

    public static ParseResult parseInsomnia(JsonNode root) {
        Map<String, JsonNode> byId = new HashMap<>();
        List<JsonNode> requests = new ArrayList<>();
        List<JsonNode> environments = new ArrayList<>();
        String title = "Insomnia export";
        for (JsonNode r : root.path("resources")) {
            String id = r.path("_id").asText("");
            if (!id.isEmpty()) {
                byId.put(id, r);
            }
            switch (r.path("_type").asText("")) {
                case "request" -> requests.add(r);
                case "environment" -> environments.add(r);
                case "workspace" -> title = r.path("name").asText(title);
                default -> { }
            }
        }
        // Base environments (parent is the workspace) first, sub-environments override.
        environments.sort((a, b) -> Boolean.compare(isSubEnvironment(a, byId), isSubEnvironment(b, byId)));
        Map<String, String> vars = new LinkedHashMap<>();
        List<String> envNames = new ArrayList<>();
        for (JsonNode env : environments) {
            flatten("", env.path("data"), vars, 0);
            envNames.add(env.path("name").asText(""));
        }

        RequestSet set = new RequestSet(false);
        Set<String> unresolved = new LinkedHashSet<>();
        boolean tags = false;
        boolean auth = false;
        for (JsonNode r : requests) {
            String label = folderPath(r, byId) + r.path("name").asText("");
            String url = r.path("url").asText("");
            tags |= url.contains("{%");
            List<String[]> headers = new ArrayList<>();
            for (JsonNode h : r.path("headers")) {
                if (!h.path("disabled").asBoolean(false)) {
                    headers.add(new String[]{resolve(h.path("name").asText(""), vars, unresolved),
                            resolve(h.path("value").asText(""), vars, unresolved)});
                }
            }
            List<String> query = new ArrayList<>();
            for (JsonNode p : r.path("parameters")) {
                if (!p.path("disabled").asBoolean(false)) {
                    query.add(form(resolve(p.path("name").asText(""), vars, unresolved)) + "="
                            + form(resolve(p.path("value").asText(""), vars, unresolved)));
                }
            }
            JsonNode body = r.path("body");
            String mime = body.path("mimeType").asText("");
            String text = body.path("text").isTextual() ? resolve(body.get("text").asText(), vars, unresolved) : null;
            if (text == null && body.path("params").isArray() && !body.get("params").isEmpty()) {
                List<String> pairs = new ArrayList<>();
                for (JsonNode p : body.get("params")) {
                    if (!p.path("disabled").asBoolean(false) && !"file".equals(p.path("type").asText(""))) {
                        pairs.add(form(resolve(p.path("name").asText(""), vars, unresolved)) + "="
                                + form(resolve(p.path("value").asText(""), vars, unresolved)));
                    }
                }
                text = String.join("&", pairs);
                if (mime.isEmpty() || mime.startsWith("multipart/")) {
                    mime = "application/x-www-form-urlencoded";
                }
            }
            if ("application/graphql".equals(mime) && text != null) {
                text = graphqlBody(text); // Insomnia stores {query, variables} as text
                mime = "application/json";
            }
            auth |= r.path("authentication").path("type").isTextual()
                    && !r.path("authentication").path("type").asText("").equals("none");
            set.add(label, r.path("method").asText("GET"), withQuery(resolveUrl(url, vars, unresolved), query),
                    headers, text, mime);
        }
        if (!envNames.isEmpty()) {
            set.warn("Variables resolved from the environment(s): " + String.join(", ", envNames) + ".");
        }
        finish(set, unresolved, tags, auth, "Insomnia");
        return set.result(ApiSpec.Version.INSOMNIA_4, title);
    }

    private static boolean isSubEnvironment(JsonNode env, Map<String, JsonNode> byId) {
        JsonNode parent = byId.get(env.path("parentId").asText(""));
        return parent != null && "environment".equals(parent.path("_type").asText(""));
    }

    private static String folderPath(JsonNode r, Map<String, JsonNode> byId) {
        List<String> names = new ArrayList<>();
        JsonNode cur = byId.get(r.path("parentId").asText(""));
        for (int i = 0; cur != null && i < MAX_DEPTH && "request_group".equals(cur.path("_type").asText("")); i++) {
            names.add(0, cur.path("name").asText(""));
            cur = byId.get(cur.path("parentId").asText(""));
        }
        return names.isEmpty() ? "" : String.join(" / ", names) + " / ";
    }

    // ---- Bruno -------------------------------------------------------------------------

    public static ParseResult parseBruno(JsonNode root) {
        Map<String, String> vars = new LinkedHashMap<>();
        String envName = null;
        JsonNode envs = root.path("environments");
        if (envs.isArray() && !envs.isEmpty()) {
            JsonNode env = envs.get(0);
            envName = env.path("name").asText("");
            for (JsonNode v : env.path("variables")) {
                if (v.path("enabled").asBoolean(true) && vars.size() < MAX_VARIABLES) {
                    vars.put(v.path("name").asText(""), v.path("value").asText(""));
                }
            }
        }
        RequestSet set = new RequestSet(false);
        Set<String> unresolved = new LinkedHashSet<>();
        boolean[] flags = new boolean[2]; // scripts, auth
        walkBruno(root.path("items"), "", vars, unresolved, set, flags, 0);
        if (envName != null) {
            set.warn("Variables resolved from the environment \"" + envName + "\""
                    + (envs.size() > 1 ? " (the first of " + envs.size() + ")." : "."));
        }
        if (flags[0]) {
            set.warn("Pre-request / post-response scripts and tests were not run.");
        }
        finish(set, unresolved, false, flags[1], "Bruno");
        return set.result(ApiSpec.Version.BRUNO, root.path("name").asText("Bruno collection"));
    }

    private static void walkBruno(JsonNode items, String prefix, Map<String, String> vars, Set<String> unresolved,
                                  RequestSet set, boolean[] flags, int depth) {
        if (depth > MAX_DEPTH || !items.isArray()) {
            return;
        }
        for (JsonNode item : items) {
            String type = item.path("type").asText("");
            String name = item.path("name").asText("");
            if (type.equals("folder")) {
                walkBruno(item.path("items"), prefix + name + " / ", vars, unresolved, set, flags, depth + 1);
                continue;
            }
            if (!type.equals("http-request") && !type.equals("graphql-request")) {
                continue;
            }
            JsonNode req = item.path("request");
            flags[0] |= !req.path("script").path("req").asText("").isBlank()
                    || !req.path("script").path("res").asText("").isBlank() || !req.path("tests").asText("").isBlank();
            String mode = req.path("auth").path("mode").asText("none");
            flags[1] |= !mode.equals("none") && !mode.equals("inherit");
            List<String[]> headers = new ArrayList<>();
            for (JsonNode h : req.path("headers")) {
                if (h.path("enabled").asBoolean(true)) {
                    headers.add(new String[]{resolve(h.path("name").asText(""), vars, unresolved),
                            resolve(h.path("value").asText(""), vars, unresolved)});
                }
            }
            String url = req.path("url").asText("");
            Map<String, String> pathValues = new LinkedHashMap<>();
            for (JsonNode p : req.path("params")) {
                if (p.path("enabled").asBoolean(true) && "path".equals(p.path("type").asText(""))) {
                    pathValues.put(p.path("name").asText(""), resolve(p.path("value").asText(""), vars, unresolved));
                }
            }
            JsonNode body = req.path("body");
            String bodyMode = body.path("mode").asText("none");
            String text = null;
            String mime = null;
            switch (bodyMode) {
                case "json" -> {
                    text = resolve(body.path("json").asText(""), vars, unresolved);
                    mime = "application/json";
                }
                case "xml" -> {
                    text = resolve(body.path("xml").asText(""), vars, unresolved);
                    mime = "application/xml";
                }
                case "text" -> {
                    text = resolve(body.path("text").asText(""), vars, unresolved);
                    mime = "text/plain";
                }
                case "sparql" -> {
                    text = resolve(body.path("sparql").asText(""), vars, unresolved);
                    mime = "application/sparql-query";
                }
                case "formUrlEncoded", "multipartForm" -> {
                    List<String> pairs = new ArrayList<>();
                    for (JsonNode f : body.path(bodyMode)) {
                        if (f.path("enabled").asBoolean(true) && !"file".equals(f.path("type").asText(""))) {
                            pairs.add(form(resolve(f.path("name").asText(""), vars, unresolved)) + "="
                                    + form(resolve(f.path("value").asText(""), vars, unresolved)));
                        }
                    }
                    text = String.join("&", pairs);
                    mime = "application/x-www-form-urlencoded";
                }
                case "graphql" -> {
                    ObjectNode o = JsonNodeFactory.instance.objectNode();
                    o.put("query", resolve(body.path("graphql").path("query").asText(""), vars, unresolved));
                    String variables = resolve(body.path("graphql").path("variables").asText(""), vars, unresolved);
                    o.set("variables", parseOrEmpty(variables));
                    text = o.toString();
                    mime = "application/json";
                }
                default -> { }
            }
            String resolvedUrl = resolveUrl(url, vars, unresolved);
            for (Map.Entry<String, String> pv : pathValues.entrySet()) {
                // Bruno path params are ":name" segments; the value is filled in for replay.
                resolvedUrl = resolvedUrl.replaceAll("(?<=/):" + Pattern.quote(pv.getKey()) + "(?=/|\\?|$)",
                        Matcher.quoteReplacement(pv.getValue().isEmpty() ? "{" + pv.getKey() + "}" : pv.getValue()));
            }
            String method = type.equals("graphql-request") ? "POST" : req.path("method").asText("GET");
            set.add(prefix + name, method, resolvedUrl, headers, text, mime);
        }
    }

    // ---- Shared ------------------------------------------------------------------------

    /** Resolve variables; a host that is still a variable is dropped so the path stays usable. */
    private static String resolveUrl(String url, Map<String, String> vars, Set<String> unresolved) {
        String resolved = resolve(url.trim(), vars, unresolved);
        Matcher leading = LEADING_VAR.matcher(resolved);
        if (leading.lookingAt()) {
            resolved = resolved.substring(leading.end());
        }
        if (!resolved.contains("://") && !resolved.startsWith("/")) {
            resolved = resolved.matches("^[A-Za-z0-9.\\-]+(:\\d+)?(/.*)?$") && resolved.contains(".")
                    ? "http://" + resolved : "/" + resolved;
        }
        // Remaining {{var}} in the path become {var} path parameters.
        return VAR.matcher(resolved).replaceAll(m -> Matcher.quoteReplacement("{" + m.group(1) + "}"));
    }

    private static String resolve(String text, Map<String, String> vars, Set<String> unresolved) {
        if (text == null || !text.contains("{{")) {
            return text == null ? "" : text;
        }
        Matcher m = VAR.matcher(text);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String value = vars.get(m.group(1));
            if (value == null) {
                unresolved.add(m.group(1));
                m.appendReplacement(out, Matcher.quoteReplacement(m.group()));
            } else {
                m.appendReplacement(out, Matcher.quoteReplacement(value));
            }
        }
        m.appendTail(out);
        return out.toString();
    }

    private static void flatten(String prefix, JsonNode node, Map<String, String> out, int depth) {
        if (depth > MAX_DEPTH || out.size() >= MAX_VARIABLES || node == null) {
            return;
        }
        if (node.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> it = node.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                flatten(prefix.isEmpty() ? e.getKey() : prefix + "." + e.getKey(), e.getValue(), out, depth + 1);
            }
        } else if (node.isValueNode() && !prefix.isEmpty()) {
            out.put(prefix, node.asText());
        }
    }

    private static String withQuery(String url, List<String> query) {
        if (query.isEmpty()) {
            return url;
        }
        return url + (url.contains("?") ? "&" : "?") + String.join("&", query);
    }

    private static String graphqlBody(String text) {
        JsonNode parsed = parseOrEmpty(text);
        if (parsed.isObject() && parsed.has("query")) {
            return parsed.toString();
        }
        ObjectNode o = JsonNodeFactory.instance.objectNode();
        o.put("query", text);
        return o.toString();
    }

    private static JsonNode parseOrEmpty(String json) {
        if (json == null || json.isBlank()) {
            return JsonNodeFactory.instance.objectNode();
        }
        try {
            JsonNode n = new SpecLoader().load(json);
            return n == null ? JsonNodeFactory.instance.objectNode() : n;
        } catch (SpecException e) {
            return JsonNodeFactory.instance.objectNode();
        }
    }

    private static void finish(RequestSet set, Set<String> unresolved, boolean tags, boolean auth, String tool) {
        if (!unresolved.isEmpty()) {
            List<String> names = new ArrayList<>(unresolved);
            set.warn("Undefined variables, left as {{name}} (or {name} path parameters): "
                    + String.join(", ", names.subList(0, Math.min(20, names.size())))
                    + (names.size() > 20 ? ", ..." : "") + ". Set them as parameter values.");
        }
        if (tags) {
            set.warn(tool + " template tags ({% ... %}) are not evaluated.");
        }
        if (auth) {
            set.warn(tool + " request authentication settings were not imported: use an auth profile.");
        }
    }

    private static String pathOf(String url) {
        int scheme = url.indexOf("://");
        int slash = url.indexOf('/', scheme < 0 ? 0 : scheme + 3);
        String path = slash < 0 ? "/" : url.substring(slash);
        int q = path.indexOf('?');
        return q < 0 ? path : path.substring(0, q);
    }

    private static String form(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
