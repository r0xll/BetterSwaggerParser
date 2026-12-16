package io.github.r0xll.betterswagger.core;

import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds the documented operation for an observed request: method plus path below
 * the API's base path, with {@code {param}} segments matching any one segment.
 * More specific templates win ({@code /users/me} over {@code /users/{id}}).
 * Immutable and thread-safe.
 */
public final class EndpointMatcher {

    private record Template(Endpoint endpoint, Pattern regex, int literalChars) { }

    private final List<Template> templates = new ArrayList<>();
    private final String basePath;

    public EndpointMatcher(List<Endpoint> endpoints, String basePath) {
        this.basePath = normalizeBase(basePath);
        for (Endpoint e : endpoints) {
            templates.add(new Template(e, regex(e.path()), e.path().replaceAll("\\{[^/{}]+}", "").length()));
        }
        templates.sort(Comparator.comparingInt(Template::literalChars).reversed());
    }

    /** Matcher for the endpoints of {@code spec} below the path of {@code baseUrl}. */
    public static EndpointMatcher forBaseUrl(List<Endpoint> endpoints, String baseUrl) {
        String path = "";
        try {
            URI uri = URI.create(baseUrl == null ? "" : baseUrl.trim());
            path = uri.getRawPath() == null ? "" : uri.getRawPath();
        } catch (IllegalArgumentException ignored) {
            // no base path
        }
        return new EndpointMatcher(endpoints, path);
    }

    /** The matching endpoint, or null. {@code pathAndQuery} may carry a query string. */
    public Endpoint match(String method, String pathAndQuery) {
        if (method == null || pathAndQuery == null) {
            return null;
        }
        String path = pathAndQuery;
        int q = path.indexOf('?');
        if (q >= 0) {
            path = path.substring(0, q);
        }
        if (!basePath.isEmpty()) {
            if (!(path.equals(basePath) || path.startsWith(basePath + "/"))) {
                return null;
            }
            path = path.substring(basePath.length());
        }
        if (path.isEmpty()) {
            path = "/";
        }
        String m = method.toUpperCase(Locale.ROOT);
        for (Template t : templates) {
            if (t.endpoint().method().equalsIgnoreCase(m) && t.regex().matcher(path).matches()) {
                return t.endpoint();
            }
        }
        return null;
    }

    static String normalizeBase(String basePath) {
        String b = basePath == null ? "" : basePath.trim();
        while (b.endsWith("/")) {
            b = b.substring(0, b.length() - 1);
        }
        return b;
    }

    static Pattern regex(String template) {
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
}
