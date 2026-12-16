package io.github.r0xll.betterswagger.core;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * What an active auth profile adds to every request: headers, query parameters
 * and cookies. When present, these replace the document's own auth placeholders.
 * {@link #ANONYMOUS} instead strips the document's auth entirely, for sending a
 * request with no credentials at all (the "No auth" column of the auth matrix).
 */
public record AuthValues(Map<String, String> headers, Map<String, String> query, Map<String, String> cookies,
                         boolean anonymous) {

    public static final AuthValues NONE = new AuthValues(Map.of(), Map.of(), Map.of());

    /** No credentials: the document's own auth placeholders are left out too. */
    public static final AuthValues ANONYMOUS = new AuthValues(Map.of(), Map.of(), Map.of(), true);

    public AuthValues {
        headers = Collections.unmodifiableMap(new LinkedHashMap<>(headers));
        query = Collections.unmodifiableMap(new LinkedHashMap<>(query));
        cookies = Collections.unmodifiableMap(new LinkedHashMap<>(cookies));
    }

    public AuthValues(Map<String, String> headers, Map<String, String> query, Map<String, String> cookies) {
        this(headers, query, cookies, false);
    }

    public static AuthValues header(String name, String value) {
        return new AuthValues(Map.of(name, value), Map.of(), Map.of());
    }

    public boolean isEmpty() {
        return headers.isEmpty() && query.isEmpty() && cookies.isEmpty();
    }
}
