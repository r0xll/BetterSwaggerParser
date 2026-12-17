package io.github.r0xll.betterswagger.core;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds a raw HTTP/1.1 request string for an {@link Endpoint} against a chosen
 * base URL. Pure string construction: it performs no network I/O (the Burp layer
 * is responsible for actually issuing the request via Burp's own networking,
 * BApp rule 5). Path/query values are URL-encoded so untrusted example data
 * cannot break request framing.
 */
public final class RequestBuilder {

    /**
     * Result: the raw request text plus the derived (host, port, https) target and,
     * when values were marked, the byte ranges of parameter and body-field values
     * in the UTF-8 encoded request (Intruder payload positions).
     */
    public static final class BuiltRequest {
        public final String raw;
        public final String host;
        public final int port;
        public final boolean secure;
        public final List<int[]> positions;

        BuiltRequest(String raw, String host, int port, boolean secure, List<int[]> positions) {
            this.raw = raw;
            this.host = host;
            this.port = port;
            this.secure = secure;
            this.positions = List.copyOf(positions);
        }
    }

    /** Most payload positions marked in one request. */
    public static final int MAX_POSITIONS = 200;

    // Private-use characters that bracket a value while the request is assembled;
    // they are removed again, and their places become the payload positions.
    private static final char OPEN = '\uE000';
    private static final char CLOSE = '\uE001';

    /**
     * @param endpoint    the operation to build a request for
     * @param baseUrl     a base URL (scheme://host[:port][/basePath])
     * @param extraHeaders user-supplied headers (e.g. Authorization), trusted input
     */
    public BuiltRequest build(Endpoint endpoint, String baseUrl, Map<String, String> extraHeaders) {
        return build(endpoint, baseUrl, extraHeaders, AuthValues.NONE);
    }

    /**
     * @param auth values from the active auth profile; when non-empty they replace
     *             the document's own auth placeholders. Custom headers still win.
     */
    public BuiltRequest build(Endpoint endpoint, String baseUrl, Map<String, String> extraHeaders,
                              AuthValues auth) {
        return build(endpoint, baseUrl, extraHeaders, auth, false);
    }

    /**
     * @param markValues also return the byte ranges of path, query, header and
     *                   cookie parameter values and of body-field values (JSON
     *                   scalars, XML leaf text, form values), for Intruder; auth
     *                   values and custom headers are never marked
     */
    public BuiltRequest build(Endpoint endpoint, String baseUrl, Map<String, String> extraHeaders,
                              AuthValues auth, boolean markValues) {
        URI base = URI.create(baseUrl.trim());
        String scheme = base.getScheme() == null ? "https" : base.getScheme().toLowerCase(java.util.Locale.ROOT);
        boolean secure = "https".equals(scheme);
        String host = base.getHost();
        if (host == null) {
            throw new SpecException("Base URL has no host: " + baseUrl);
        }
        int port = base.getPort() != -1 ? base.getPort() : (secure ? 443 : 80);

        String basePath = base.getPath() == null ? "" : stripTrailingSlash(base.getPath());

        // Path parameters: substitute into the template, URL-encoding each value.
        // A literal U+E000 / U+E001 in the untrusted template would be taken for a
        // marker: percent-encode it (its UTF-8 bytes) like any other non-ASCII character.
        String path = endpoint.path().replace(String.valueOf(OPEN), "%EE%80%80")
                .replace(String.valueOf(CLOSE), "%EE%80%81");
        List<String> query = new ArrayList<>();
        List<String> cookies = new ArrayList<>();
        // Preserve insertion order; user headers applied last so they can override.
        Map<String, String> headers = new LinkedHashMap<>();

        for (Param p : endpoint.parameters()) {
            if (!p.included()) {
                continue; // documented-only parameter the user has not given a value
            }
            switch (p.in()) {
                case PATH -> path = path.replace("{" + p.name() + "}", mark(encode(p.exampleValue()), markValues));
                case QUERY -> query.add(encode(p.name()) + "=" + mark(encode(p.exampleValue()), markValues));
                case HEADER -> putHeaderIfAbsent(headers, p.name(), mark(p.exampleValue(), markValues));
                case COOKIE -> cookies.add(encode(p.name()) + "=" + mark(encode(p.exampleValue()), markValues));
                case FORM -> { /* folded into the body upstream */ }
            }
        }

        AuthValues profile = auth == null ? AuthValues.NONE : auth;
        if (profile.anonymous()) {
            // No credentials at all: the document's auth placeholders are left out.
        } else if (profile.isEmpty()) {
            // The document's own auth (placeholders, or real values from a Postman collection).
            for (SecurityRequirement sr : endpoint.security()) {
                switch (sr.kind()) {
                    case HEADER -> putHeaderIfAbsent(headers, sr.parameterName(),
                            literal(sr.placeholderValue(), markValues));
                    case QUERY -> query.add(encode(sr.parameterName()) + "=" + encode(sr.placeholderValue()));
                    case COOKIE -> cookies.add(encode(sr.parameterName()) + "=" + encode(sr.placeholderValue()));
                }
            }
        } else {
            // An active auth profile replaces it, and overrides parameters of the same name.
            profile.headers().forEach((name, value) -> putHeader(headers, name, literal(value, markValues)));
            profile.query().forEach((name, value) -> replacePair(query, name, value));
            profile.cookies().forEach((name, value) -> replacePair(cookies, name, value));
        }

        if (!METHOD.matcher(endpoint.method()).matches()) {
            throw new SpecException("Refusing to build a request with an invalid method.");
        }
        // The path template comes from an untrusted document (an OpenAPI path key or a
        // Postman URL), so escape anything that could break the request line.
        String requestTarget = escapePathChars(basePath + path);
        if (!query.isEmpty()) {
            requestTarget += "?" + String.join("&", query);
        }

        StringBuilder sb = new StringBuilder();
        sb.append(endpoint.method()).append(' ').append(requestTarget).append(" HTTP/1.1\r\n");
        // A custom Host header (virtual-host testing) replaces the derived one: one Host line, never two.
        String hostValue = hostHeader(host, port, secure);
        String customHost = null;
        if (extraHeaders != null) {
            for (Map.Entry<String, String> h : extraHeaders.entrySet()) {
                if (h.getKey() != null && h.getKey().trim().equalsIgnoreCase("Host") && h.getValue() != null) {
                    customHost = h.getKey();
                    hostValue = literal(h.getValue(), markValues);
                }
            }
        }
        sb.append("Host: ").append(sanitizeHeaderValue(hostValue)).append("\r\n");

        if (endpoint.hasBody() && endpoint.requestContentType() != null) {
            putHeaderIfAbsent(headers, "Content-Type", literal(endpoint.requestContentType(), markValues));
        }
        if (!cookies.isEmpty()) {
            putHeaderIfAbsent(headers, "Cookie", String.join("; ", cookies));
        }
        putHeaderIfAbsent(headers, "Accept", "*/*");
        putHeaderIfAbsent(headers, "Connection", "close");

        // User-supplied headers win over everything synthesized above.
        if (extraHeaders != null) {
            String skip = customHost;
            extraHeaders.forEach((name, value) -> {
                if (!name.equals(skip)) {
                    putHeader(headers, name, literal(value, markValues));
                }
            });
        }

        String body = endpoint.hasBody() ? endpoint.requestBody() : "";
        byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
        if (endpoint.hasBody()) {
            putHeader(headers, "Content-Length", Integer.toString(bodyBytes.length));
        }

        for (Map.Entry<String, String> h : headers.entrySet()) {
            sb.append(sanitizeHeaderName(literal(h.getKey(), markValues))).append(": ")
              .append(sanitizeHeaderValue(h.getValue())).append("\r\n");
        }
        sb.append("\r\n");
        if (endpoint.hasBody()) {
            sb.append(markValues ? markBody(body, endpoint.requestContentType()) : body);
        }

        if (!markValues) {
            return new BuiltRequest(sb.toString(), host, port, secure, List.of());
        }
        return unmark(sb.toString(), host, port, secure);
    }

    private static String mark(String value, boolean markValues) {
        return markValues ? OPEN + strip(value) + CLOSE : value;
    }

    /** Text that is never a payload position: drop marker characters it may carry. */
    private static String literal(String s, boolean markValues) {
        return markValues && s != null ? strip(s) : s;
    }

    private static String strip(String s) {
        return s.replace(String.valueOf(OPEN), "").replace(String.valueOf(CLOSE), "");
    }

    /** Remove the markers, turning each bracketed value into a byte range of the UTF-8 request. */
    private static BuiltRequest unmark(String marked, String host, int port, boolean secure) {
        StringBuilder out = new StringBuilder(marked.length());
        List<int[]> positions = new ArrayList<>();
        int bytes = 0;
        int open = -1;
        boolean valid = true;
        for (int i = 0; i < marked.length(); i++) {
            char c = marked.charAt(i);
            if (c == OPEN) {
                valid &= open < 0;
                open = bytes;
            } else if (c == CLOSE) {
                valid &= open >= 0;
                if (open >= 0 && bytes > open && positions.size() < MAX_POSITIONS) {
                    positions.add(new int[]{open, bytes});
                }
                open = -1;
            } else {
                out.append(c);
                bytes += utf8Length(marked, i);
                if (Character.isHighSurrogate(c) && i + 1 < marked.length()
                        && Character.isLowSurrogate(marked.charAt(i + 1))) {
                    out.append(marked.charAt(++i));
                }
            }
        }
        return new BuiltRequest(out.toString(), host, port, secure, valid && open < 0 ? positions : List.of());
    }

    private static int utf8Length(String s, int i) {
        char c = s.charAt(i);
        if (c < 0x80) {
            return 1;
        }
        if (c < 0x800) {
            return 2;
        }
        if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
            return 4;
        }
        return 3;
    }

    private static final java.util.regex.Pattern XML_LEAF =
            java.util.regex.Pattern.compile(">([^<>]*[^<>\\s][^<>]*)</");

    private static final java.util.regex.Pattern BOUNDARY =
            java.util.regex.Pattern.compile("(?i)boundary=\"?([^\";\\s]{1,200})\"?");

    /** Text parts of a multipart/form-data body; part headers and file parts are left alone. */
    static void multipartRanges(String body, String contentType, List<int[]> ranges) {
        java.util.regex.Matcher b = BOUNDARY.matcher(contentType);
        if (!b.find()) {
            return;
        }
        String delimiter = "--" + b.group(1);
        int at = body.startsWith(delimiter) ? 0 : body.indexOf("\r\n" + delimiter);
        if (at > 0) {
            at += 2;
        }
        while (at >= 0 && ranges.size() < MAX_POSITIONS) {
            int after = at + delimiter.length();
            if (!body.startsWith("\r\n", after)) {
                return; // closing delimiter ("--") or malformed
            }
            int partStart = after + 2;
            int headersEnd = body.indexOf("\r\n\r\n", partStart);
            int next = body.indexOf("\r\n" + delimiter, partStart);
            if (headersEnd < 0 || next < 0 || headersEnd > next) {
                return;
            }
            String headers = body.substring(partStart, headersEnd).toLowerCase(java.util.Locale.ROOT);
            int valueStart = headersEnd + 4;
            if (!headers.contains("filename=") && next > valueStart) {
                ranges.add(new int[]{valueStart, next});
            }
            at = next + 2;
        }
    }

    /** Bracket the body's field values: JSON scalars, XML leaf text, form values, multipart text parts. */
    static String markBody(String body, String contentType) {
        String clean = strip(body);
        String ct = contentType == null ? "" : contentType.toLowerCase(java.util.Locale.ROOT);
        List<int[]> ranges = new ArrayList<>();
        if (ct.contains("json")) {
            jsonRanges(clean, ranges);
        } else if (ct.contains("xml")) {
            java.util.regex.Matcher m = XML_LEAF.matcher(clean);
            while (m.find() && ranges.size() < MAX_POSITIONS) {
                ranges.add(new int[]{m.start(1), m.end(1)});
            }
        } else if (ct.startsWith("multipart/form-data")) {
            multipartRanges(clean, contentType, ranges); // the boundary is case-sensitive
        } else if (ct.contains("x-www-form-urlencoded")) {
            int start = 0;
            for (String pair : clean.split("&", -1)) {
                int eq = pair.indexOf('=');
                if (eq >= 0 && eq + 1 < pair.length() && ranges.size() < MAX_POSITIONS) {
                    ranges.add(new int[]{start + eq + 1, start + pair.length()});
                }
                start += pair.length() + 1;
            }
        }
        StringBuilder out = new StringBuilder(clean);
        for (int i = ranges.size() - 1; i >= 0; i--) {
            out.insert(ranges.get(i)[1], CLOSE).insert(ranges.get(i)[0], OPEN);
        }
        return out.toString();
    }

    /** Character ranges of the scalar values in a JSON document (string values without quotes). */
    private static void jsonRanges(String json, List<int[]> ranges) {
        try (com.fasterxml.jackson.core.JsonParser parser = JSON.createParser(json)) {
            com.fasterxml.jackson.core.JsonToken token;
            while ((token = parser.nextToken()) != null && ranges.size() < MAX_POSITIONS) {
                if (!token.isScalarValue()) {
                    continue;
                }
                parser.finishToken(); // string contents are read lazily; the end offset needs them
                int start = (int) parser.currentTokenLocation().getCharOffset();
                int end = (int) parser.currentLocation().getCharOffset();
                if (token == com.fasterxml.jackson.core.JsonToken.VALUE_STRING) {
                    start++;
                    end--;
                }
                if (start >= 0 && end >= start && end <= json.length()) {
                    ranges.add(new int[]{start, end});
                }
            }
        } catch (java.io.IOException | RuntimeException e) {
            ranges.clear(); // not JSON after all: no body positions
        }
    }

    private static final com.fasterxml.jackson.core.JsonFactory JSON = com.fasterxml.jackson.core.JsonFactory.builder()
            .streamReadConstraints(com.fasterxml.jackson.core.StreamReadConstraints.builder()
                    .maxNestingDepth(SpecLoader.MAX_NESTING_DEPTH).build())
            .build();

    private static String hostHeader(String host, int port, boolean secure) {
        boolean defaultPort = (secure && port == 443) || (!secure && port == 80);
        return defaultPort ? host : host + ":" + port;
    }

    private static String stripTrailingSlash(String s) {
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }

    /** Set a header, replacing any existing one whose name differs only in case. */
    private static void putHeader(Map<String, String> headers, String name, String value) {
        headers.keySet().removeIf(existing -> existing.equalsIgnoreCase(name));
        headers.put(name, value);
    }

    private static void putHeaderIfAbsent(Map<String, String> headers, String name, String value) {
        for (String existing : headers.keySet()) {
            if (existing.equalsIgnoreCase(name)) {
                return;
            }
        }
        headers.put(name, value);
    }

    /** Replace every {@code name=...} pair (query or cookie) with a single new one. */
    private static void replacePair(List<String> pairs, String name, String value) {
        String key = encode(name) + "=";
        pairs.removeIf(pair -> pair.startsWith(key));
        pairs.add(key + encode(value));
    }

    private static final java.util.regex.Pattern METHOD = java.util.regex.Pattern.compile("[A-Za-z]{1,20}");

    /**
     * Percent-encode characters that are not allowed in a request-target path:
     * controls (CR/LF included), space, non-ASCII and the RFC 3986 "unsafe" set.
     * {@code %}, {@code /}, {@code ?} and {@code #} are kept, so existing
     * percent-encoding and the path's meaning are preserved.
     */
    static String escapePathChars(String path) {
        if (path.indexOf(OPEN) >= 0 || path.indexOf(CLOSE) >= 0) {
            // Escape the pieces between markers, keeping the markers themselves.
            StringBuilder out = new StringBuilder(path.length());
            StringBuilder piece = new StringBuilder();
            for (int i = 0; i < path.length(); i++) {
                char c = path.charAt(i);
                if (c == OPEN || c == CLOSE) {
                    out.append(escapePathChars(piece.toString())).append(c);
                    piece.setLength(0);
                } else {
                    piece.append(c);
                }
            }
            return out.append(escapePathChars(piece.toString())).toString();
        }
        StringBuilder out = new StringBuilder(path.length());
        for (byte b : path.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xFF;
            if (c <= 0x20 || c >= 0x7F || "\"<>\\^`{|}".indexOf(c) >= 0) {
                out.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)))
                   .append(Character.toUpperCase(Character.forDigit(c & 0xF, 16)));
            } else {
                out.append((char) c);
            }
        }
        return out.toString();
    }

    private static String encode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8)
                .replace("+", "%20");
    }

    /** Strip CR/LF from header names to prevent header injection via spec data. */
    private static String sanitizeHeaderName(String name) {
        return name.replaceAll("[\\r\\n:]", "");
    }

    /** Strip CR/LF from header values to prevent response/request splitting. */
    private static String sanitizeHeaderValue(String value) {
        return value == null ? "" : value.replaceAll("[\\r\\n]", "");
    }
}
