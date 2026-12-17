package io.github.r0xll.betterswagger.core;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Turns concrete recorded requests (HAR entries, Insomnia / Bruno requests) into
 * endpoints: the origin becomes a base URL, the query string becomes query
 * parameters, headers are kept minus transport, browser and credential noise, and
 * the body stays as recorded. With ID grouping (captures), ID-like path segments
 * become {@code {id}} path parameters prefilled with the observed value, and
 * repeats of the same method and path are imported once, with the query
 * parameters of every repeat merged in.
 *
 * <p>Input is untrusted: everything is size-capped and only http(s) URLs are taken.
 */
final class RequestSet {

    static final int MAX_REQUESTS = 2000;
    static final int MAX_BODY_CHARS = 1024 * 1024;
    static final int MAX_HEADERS = 50;
    static final int MAX_QUERY_PARAMS = 100;

    /** Not worth replaying: set by the transport or the browser, or recomputed by Burp. */
    private static final Set<String> NOISE = Set.of("host", "content-length", "connection", "keep-alive",
            "transfer-encoding", "te", "upgrade", "proxy-connection", "accept-encoding", "upgrade-insecure-requests",
            "priority", "if-none-match", "if-modified-since");
    /** Credentials: captured sessions are the tester's to re-supply (auth profile, custom headers). */
    private static final Set<String> CREDENTIALS = Set.of("authorization", "cookie", "proxy-authorization");

    private final boolean groupIds;
    private final List<Endpoint> endpoints = new ArrayList<>();
    private final Map<String, Integer> seen = new LinkedHashMap<>(); // method + origin + template -> index
    private final Map<String, Integer> origins = new LinkedHashMap<>();
    private final List<String> warnings = new ArrayList<>();
    private final Set<String> droppedCredentials = new LinkedHashSet<>();
    private int duplicates;
    private int skipped;
    private boolean capped;

    RequestSet(boolean groupIds) {
        this.groupIds = groupIds;
    }

    /**
     * Add one request. {@code url} is absolute http(s), or a path when the host was an
     * unresolved variable (then no base URL is recorded). {@code {name}} segments in
     * the path become path parameters.
     */
    void add(String label, String method, String url, List<String[]> headers, String body, String contentType) {
        if (endpoints.size() >= MAX_REQUESTS) {
            capped = true;
            return;
        }
        String m = method == null ? "GET" : method.trim().toUpperCase(Locale.ROOT);
        if (!m.matches("[A-Z]{1,20}") || url == null) {
            skipped++;
            return;
        }
        String raw = url.trim();
        int hash = raw.indexOf('#');
        if (hash >= 0) {
            raw = raw.substring(0, hash);
        }
        if (raw.matches("(?s)^[A-Za-z][A-Za-z0-9+.\\-]{0,31}:(?!//).*") && !raw.matches("(?s)^[^/?]*:\\d.*")) {
            skipped++; // javascript:, data:, about:, mailto: ...
            return;
        }
        String origin = null;
        String rest = raw;
        int schemeEnd = raw.indexOf("://");
        if (schemeEnd > 0) {
            String scheme = raw.substring(0, schemeEnd).toLowerCase(Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https")) {
                skipped++;
                return;
            }
            int slash = raw.indexOf('/', schemeEnd + 3);
            int query = raw.indexOf('?', schemeEnd + 3);
            int end = slash < 0 ? (query < 0 ? raw.length() : query) : (query < 0 ? slash : Math.min(slash, query));
            String host = raw.substring(schemeEnd + 3, end);
            if (host.isEmpty() || host.contains("@") || host.length() > 255) {
                skipped++;
                return;
            }
            origin = scheme + "://" + host;
            rest = raw.substring(end);
        }
        int q = rest.indexOf('?');
        String path = q >= 0 ? rest.substring(0, q) : rest;
        String queryString = q >= 0 ? rest.substring(q + 1) : "";
        if (path.isEmpty()) {
            path = "/";
        } else if (!path.startsWith("/")) {
            path = "/" + path;
        }

        List<Param> params = new ArrayList<>();
        String template = path;
        if (groupIds) {
            template = Coverage.normalize(path);
            String[] t = template.split("/", -1);
            String[] v = path.split("/", -1);
            for (int i = 0; i < t.length && i < v.length; i++) {
                if (t[i].startsWith("{") && t[i].endsWith("}")) {
                    params.add(new Param(t[i].substring(1, t[i].length() - 1), Param.Location.PATH, true,
                            decodePath(v[i])));
                }
            }
        }
        java.util.regex.Matcher placeholder = java.util.regex.Pattern.compile("\\{([A-Za-z0-9_.\\-]{1,100})}")
                .matcher(template);
        Set<String> named = new LinkedHashSet<>();
        params.forEach(p -> named.add(p.name()));
        while (placeholder.find()) {
            if (named.add(placeholder.group(1))) {
                params.add(new Param(placeholder.group(1), Param.Location.PATH, true, ""));
            }
        }
        for (String pair : queryString.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String name = decodeQuery(eq < 0 ? pair : pair.substring(0, eq));
            if (!name.isEmpty()) {
                params.add(new Param(name, Param.Location.QUERY, false,
                        decodeQuery(eq < 0 ? "" : pair.substring(eq + 1))));
            }
        }
        String bodyContentType = contentType;
        int kept = 0;
        for (String[] h : headers == null ? List.<String[]>of() : headers) {
            if (h == null || h.length < 2 || h[0] == null || h[0].isBlank() || h[0].startsWith(":")) {
                continue; // HTTP/2 pseudo-headers
            }
            String name = h[0].trim();
            String lower = name.toLowerCase(Locale.ROOT);
            if (NOISE.contains(lower) || lower.startsWith("sec-")) {
                continue;
            }
            if (CREDENTIALS.contains(lower)) {
                droppedCredentials.add(name);
                continue;
            }
            if (lower.equals("content-type")) {
                if (bodyContentType == null || bodyContentType.isBlank()) {
                    bodyContentType = h[1];
                }
                continue; // RequestBuilder sets it from the body's content type
            }
            if (kept++ < MAX_HEADERS) {
                params.add(new Param(name, Param.Location.HEADER, false, h[1] == null ? "" : h[1]));
            }
        }
        String key = m + " " + (origin == null ? "" : origin) + template;
        Integer known = seen.get(key);
        if (known != null) {
            duplicates++;
            mergeQuery(known, params);
            return;
        }
        seen.put(key, endpoints.size());
        if (origin != null) {
            origins.merge(origin, 1, Integer::sum);
        }
        String b = body;
        if (b != null && b.length() > MAX_BODY_CHARS) {
            b = b.substring(0, MAX_BODY_CHARS);
            warnOnce("Bodies larger than 1 MiB were truncated.");
        }
        boolean hasBody = b != null && !b.isEmpty();
        endpoints.add(new Endpoint(m, template, label == null ? "" : label, params, List.of(),
                hasBody ? b : null, hasBody ? (bodyContentType == null || bodyContentType.isBlank()
                ? "application/octet-stream" : bodyContentType) : null));
    }

    /** A repeat may carry other query parameters (?role=admin, then ?limit=10): keep them all. */
    private void mergeQuery(int index, List<Param> repeat) {
        Endpoint e = endpoints.get(index);
        List<Param> merged = new ArrayList<>(e.parameters());
        Set<String> names = new LinkedHashSet<>();
        long queries = 0;
        for (Param p : merged) {
            if (p.in() == Param.Location.QUERY) {
                names.add(p.name());
                queries++;
            }
        }
        boolean added = false;
        for (Param p : repeat) {
            if (p.in() == Param.Location.QUERY && queries < MAX_QUERY_PARAMS && names.add(p.name())) {
                merged.add(p);
                queries++;
                added = true;
            }
        }
        if (added) {
            endpoints.set(index, e.withParameters(merged));
        }
    }

    void warn(String warning) {
        warnings.add(warning);
    }

    void warnOnce(String warning) {
        if (!warnings.contains(warning)) {
            warnings.add(warning);
        }
    }

    int size() {
        return endpoints.size();
    }

    ParseResult result(ApiSpec.Version version, String title) {
        List<String> out = new ArrayList<>(warnings);
        if (capped) {
            out.add("Only the first " + MAX_REQUESTS + " distinct requests were imported.");
        }
        if (duplicates > 0) {
            out.add(duplicates + " repeated request(s) to the same method and path were imported once, with their "
                    + "query parameters merged" + (groupIds ? " (ID-like path segments are grouped as {id} parameters)."
                    : "."));
        }
        if (skipped > 0) {
            out.add(skipped + " request(s) without an http(s) URL or valid method were skipped.");
        }
        if (!droppedCredentials.isEmpty()) {
            out.add("Credential headers were not imported (" + String.join(", ", droppedCredentials)
                    + "): use an auth profile or custom headers for the session you want to test with.");
        }
        if (origins.size() > 1) {
            out.add("The requests target " + origins.size() + " hosts; requests are sent to the base URL "
                    + "selected above.");
        }
        List<String> baseUrls = new ArrayList<>(origins.keySet());
        baseUrls.sort((a, b) -> Integer.compare(origins.get(b), origins.get(a)));
        return new ParseResult(new ApiSpec(version, title, baseUrls, endpoints), out);
    }

    /** Path segments: '+' is a literal plus. */
    private static String decodePath(String s) {
        return decodeQuery(s.replace("+", "%2B"));
    }

    /** Query strings: '+' is a space (form encoding). */
    private static String decodeQuery(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }
}
