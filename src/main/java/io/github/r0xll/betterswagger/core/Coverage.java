package io.github.r0xll.betterswagger.core;

import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Compares the loaded document with real traffic (OWASP API9, improper inventory
 * management). Fed with the method, path and status of observed requests, it
 * reports:
 * <ul>
 *   <li>requests that match no documented operation (shadow / undocumented
 *       endpoints), grouped with ID-like segments collapsed to {@code {id}};</li>
 *   <li>requests to another API version than the documented one
 *       ({@code /v1/} when the spec is {@code /v2/});</li>
 *   <li>documented operations never seen in traffic, and which were seen;</li>
 *   <li>deprecated operations, noting when they still answer with a 2xx.</li>
 * </ul>
 * It also generates {@link #versionProbes probes} that retry operations under
 * other version numbers. Pure logic; thread-safe.
 */
public final class Coverage {

    public enum Kind {
        SHADOW("not in spec"), OTHER_VERSION("other API version"), NOT_EXERCISED("not exercised"),
        EXERCISED("exercised");

        private final String label;

        Kind(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /**
     * One line of the report; {@code endpoint} is the documented operation, or for a
     * shadow / other-version row an endpoint built from the observed path (ID-like
     * segments as path parameters) so it can be added to the list and sent.
     */
    public record Row(Kind kind, String method, String path, int hits, String statuses, String note,
                      Endpoint endpoint, String example) { }

    public record Report(List<Row> rows, int observed, int matched, int outside) {
        public long count(Kind kind) {
            return rows.stream().filter(r -> r.kind() == kind).count();
        }
    }

    /** Alternative-version request: an endpoint sent against {@code baseUrl}. */
    public record Probe(String version, String baseUrl, Endpoint endpoint) { }

    static final int MAX_GROUPS = 5000;
    private static final int MAX_STATUSES = 10;
    private static final Pattern VERSION = Pattern.compile("(?i)^v(\\d{1,3})$");
    private static final Pattern STATIC = Pattern.compile(
            "(?i).*\\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|otf|eot|map|html?|txt|mp4|webm)$");
    private static final Pattern UUID = Pattern.compile(
            "(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern HEX = Pattern.compile("(?i)(?=.*\\d)[0-9a-f]{8,}");
    private static final Pattern TOKEN = Pattern.compile("(?=.*\\d)(?=.*[A-Za-z])[A-Za-z0-9_\\-]{16,}");

    private record Template(Endpoint endpoint, Pattern regex) { }

    private static final class Group {
        final String method;
        final String path;
        final String example;
        final boolean otherVersion;
        final boolean sendable;
        int hits;
        final Set<Integer> statuses = new TreeSet<>();

        Group(String method, String path, String example, boolean otherVersion, boolean sendable) {
            this.method = method;
            this.path = path;
            this.example = example;
            this.otherVersion = otherVersion;
            this.sendable = sendable;
        }
    }

    private final List<Template> templates = new ArrayList<>();
    private final Map<Endpoint, int[]> hits = new LinkedHashMap<>();
    private final Map<Endpoint, Set<Integer>> endpointStatuses = new LinkedHashMap<>();
    private final Map<String, Group> groups = new LinkedHashMap<>();
    private final String basePath;
    private final Set<String> documentedVersions = new LinkedHashSet<>();
    private int observed;
    private int matched;
    private int outside;

    public Coverage(List<Endpoint> endpoints, String basePath) {
        this.basePath = normalizeBase(basePath);
        versionsOf(this.basePath).forEach(documentedVersions::add);
        for (Endpoint e : endpoints) {
            templates.add(new Template(e, templateRegex(e.path())));
            hits.put(e, new int[1]);
            endpointStatuses.put(e, new TreeSet<>());
            versionsOf(e.path()).forEach(documentedVersions::add);
        }
    }

    /** Feed one observed request (path may carry a query string); status -1 when unknown. */
    public synchronized void observe(String method, String pathAndQuery, int status) {
        if (method == null || pathAndQuery == null) {
            return;
        }
        String path = pathAndQuery;
        int q = path.indexOf('?');
        if (q >= 0) {
            path = path.substring(0, q);
        }
        if (path.isEmpty()) {
            return;
        }
        // Asset-looking paths are noise unless the document describes them, so they
        // are dropped only after documented routes had their chance to match.
        boolean asset = STATIC.matcher(path).matches();
        String m = method.toUpperCase(Locale.ROOT);

        String version = versionsOf(path).stream().findFirst().orElse(null);
        boolean otherVersion = version != null && !documentedVersions.isEmpty()
                && !documentedVersions.contains(version);
        if (!basePath.isEmpty() && !under(path, basePath)) {
            if (asset) {
                return;
            }
            observed++;
            if (otherVersion) {
                // e.g. /api/v1/... next to a documented /api/v2: a full path that the
                // selected base URL cannot send, so it gets no endpoint.
                group(m, path, true, status, false);
            } else {
                outside++;
            }
            return;
        }
        String rel = basePath.isEmpty() ? path : path.substring(basePath.length());
        if (rel.isEmpty()) {
            rel = "/";
        }
        for (Template t : templates) {
            if (t.endpoint().method().equalsIgnoreCase(m) && t.regex().matcher(rel).matches()) {
                observed++;
                hits.get(t.endpoint())[0]++;
                Set<Integer> s = endpointStatuses.get(t.endpoint());
                if (status > 0 && s.size() < MAX_STATUSES) {
                    s.add(status);
                }
                matched++;
                return;
            }
        }
        if (asset) {
            return;
        }
        observed++;
        group(m, rel, otherVersion, status, true);
    }

    private void group(String method, String path, boolean otherVersion, int status, boolean sendable) {
        String normalized = normalize(path);
        String key = method + " " + normalized;
        Group g = groups.get(key);
        if (g == null) {
            if (groups.size() >= MAX_GROUPS) {
                return;
            }
            g = new Group(method, normalized, path, otherVersion, sendable);
            groups.put(key, g);
        }
        g.hits++;
        if (status > 0 && g.statuses.size() < MAX_STATUSES) {
            g.statuses.add(status);
        }
    }

    public synchronized Report report() {
        List<Row> rows = new ArrayList<>();
        for (Group g : groups.values()) {
            Kind kind = g.otherVersion ? Kind.OTHER_VERSION : Kind.SHADOW;
            String note = g.otherVersion ? "documented version: " + String.join(", ", documentedVersions)
                    : "not documented";
            if (!g.sendable) {
                note += "; outside the base path " + basePath + " (point the base URL at that version to send it)";
            }
            rows.add(new Row(kind, g.method, g.path, g.hits, join(g.statuses), note,
                    g.sendable ? endpointFor(g) : null, g.example));
        }
        for (Map.Entry<Endpoint, int[]> e : hits.entrySet()) {
            Endpoint ep = e.getKey();
            int n = e.getValue()[0];
            Set<Integer> statuses = endpointStatuses.get(ep);
            String note = "";
            if (ep.deprecated()) {
                note = statuses.stream().anyMatch(s -> s >= 200 && s < 300)
                        ? "deprecated, still answers 2xx" : "deprecated in the spec";
            }
            rows.add(new Row(n == 0 ? Kind.NOT_EXERCISED : Kind.EXERCISED, ep.method(), ep.path(), n,
                    join(statuses), note, ep, ""));
        }
        rows.sort(Comparator.comparing(Row::kind));
        return new Report(rows, observed, matched, outside);
    }

    /** Endpoint for an observed path: ID-like segments become path parameters with the observed value. */
    private static Endpoint endpointFor(Group g) {
        List<Param> params = new ArrayList<>();
        String[] template = g.path.split("/", -1);
        String[] example = g.example.split("/", -1);
        for (int i = 0; i < template.length && i < example.length; i++) {
            if (template[i].startsWith("{") && template[i].endsWith("}")) {
                params.add(new Param(template[i].substring(1, template[i].length() - 1), Param.Location.PATH, true,
                        example[i]));
            }
        }
        return new Endpoint(g.method, g.path, "observed: " + g.example, params, List.of(), null, null);
    }

    /** {@code /users/1337/orders/9f86d081...} to {@code /users/{id}/orders/{id2}}. */
    static String normalize(String path) {
        String[] segments = path.split("/", -1);
        int ids = 0;
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < segments.length; i++) {
            String s = segments[i];
            if (i > 0) {
                out.append('/');
            }
            if (idLike(s)) {
                ids++;
                out.append(ids == 1 ? "{id}" : "{id" + ids + "}");
            } else {
                out.append(s);
            }
        }
        return out.toString();
    }

    /** True for a path to a static file (script, style, image, font...). */
    static boolean isStatic(String path) {
        return STATIC.matcher(path).matches();
    }

    static boolean idLike(String segment) {
        if (segment.isEmpty() || VERSION.matcher(segment).matches()) {
            return false;
        }
        return segment.chars().allMatch(Character::isDigit) || UUID.matcher(segment).matches()
                || HEX.matcher(segment).matches() || TOKEN.matcher(segment).matches();
    }

    /**
     * Requests that retry each endpoint under other API versions. A version in the
     * base URL ({@code https://h/api/v2}) is varied there; otherwise a version
     * segment in the endpoint's own path is. Nearby versions first, at most
     * {@code perEndpoint} alternatives each, {@code max} in all.
     */
    public static List<Probe> versionProbes(List<Endpoint> endpoints, String baseUrl, int perEndpoint, int max) {
        List<Probe> probes = new ArrayList<>();
        String basePath = basePathOf(baseUrl);
        Integer baseVersion = firstVersion(basePath);
        for (Endpoint e : endpoints) {
            if (baseVersion != null) {
                for (int v : alternatives(baseVersion, perEndpoint)) {
                    if (probes.size() >= max) {
                        return probes;
                    }
                    probes.add(new Probe("v" + v, replaceVersion(baseUrl.trim(), baseVersion, v), e));
                }
                continue;
            }
            Integer pathVersion = firstVersion(e.path());
            if (pathVersion == null) {
                continue;
            }
            for (int v : alternatives(pathVersion, perEndpoint)) {
                if (probes.size() >= max) {
                    return probes;
                }
                Endpoint alt = new Endpoint(e.method(), replaceVersion(e.path(), pathVersion, v),
                        e.summary(), e.parameters(), e.security(), e.requestBody(), e.requestContentType());
                probes.add(new Probe("v" + v, baseUrl.trim(), alt));
            }
        }
        return probes;
    }

    /** v(n-1), v(n+1), v(n-2), ... down to v1; at most {@code count}. */
    static List<Integer> alternatives(int version, int count) {
        List<Integer> out = new ArrayList<>();
        for (int d = 1; out.size() < count && d <= version + 1; d++) {
            if (version - d >= 1) {
                out.add(version - d);
            }
            if (out.size() < count && d == 1) {
                out.add(version + 1);
            }
        }
        return out;
    }

    private static String replaceVersion(String s, int from, int to) {
        Matcher m = Pattern.compile("(?i)(/)v" + from + "(?=/|$|\\?)").matcher(s);
        return m.find() ? s.substring(0, m.start()) + "/v" + to + s.substring(m.end()) : s;
    }

    private static Integer firstVersion(String path) {
        for (String segment : path.split("/")) {
            Matcher m = VERSION.matcher(segment);
            if (m.matches()) {
                return Integer.parseInt(m.group(1));
            }
        }
        return null;
    }

    private static List<String> versionsOf(String path) {
        List<String> out = new ArrayList<>();
        for (String segment : path.split("/")) {
            if (VERSION.matcher(segment).matches()) {
                out.add(segment.toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }

    private static Pattern templateRegex(String template) {
        StringBuilder regex = new StringBuilder();
        Matcher m = Pattern.compile("\\{[^/{}]+}").matcher(template);
        int last = 0;
        while (m.find()) {
            regex.append(Pattern.quote(template.substring(last, m.start()))).append("[^/]+");
            last = m.end();
        }
        regex.append(Pattern.quote(template.substring(last))).append("/?");
        return Pattern.compile(regex.toString());
    }

    private static String basePathOf(String baseUrl) {
        try {
            String p = URI.create(baseUrl.trim()).getPath();
            return p == null ? "" : p;
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private static String normalizeBase(String basePath) {
        if (basePath == null) {
            return "";
        }
        String b = basePath.trim();
        return b.endsWith("/") ? b.substring(0, b.length() - 1) : b;
    }

    private static boolean under(String path, String base) {
        return path.startsWith(base) && (path.length() == base.length() || path.charAt(base.length()) == '/');
    }

    private static String join(Set<Integer> statuses) {
        return String.join(" ", statuses.stream().map(String::valueOf).toList());
    }
}
