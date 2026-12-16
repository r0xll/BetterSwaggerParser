package io.github.r0xll.betterswagger.core;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Judges authorization from the auth matrix: the same request sent as a baseline
 * profile (normally the most privileged user), as other profiles and with no
 * credentials. Pure logic, no Burp objects.
 *
 * <p>The heuristics are the usual ones for broken object / function level
 * authorization (OWASP API1 and API5): a 2xx for another profile with a response
 * about the size of the baseline's is a likely bypass; a 2xx with a different
 * size needs a look; 401 / 403 means access control was enforced.
 */
public final class AuthMatrix {

    /** One response: HTTP status (-1 when there was none) and body length. */
    public record Observation(int status, int length) {
        public static final Observation NO_RESPONSE = new Observation(-1, 0);

        public boolean success() {
            return status >= 200 && status < 300;
        }

        public boolean denied() {
            return status == 401 || status == 403;
        }
    }

    /** Verdict for one cell, ordered from least to most interesting. */
    public enum Verdict {
        BASELINE("baseline"),
        ENFORCED("enforced"),
        ERROR("error"),
        INCONCLUSIVE("inconclusive"),
        DIFFERS("2xx, differs"),
        SAME_AS_BASELINE("same as baseline"),
        NO_AUTH_NEEDED("no auth needed");

        private final String label;

        Verdict(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }

        /** True for the verdicts that point at a likely access-control flaw. */
        public boolean finding() {
            return this == SAME_AS_BASELINE || this == NO_AUTH_NEEDED;
        }
    }

    /** Lengths within this many bytes, or this fraction of the larger, count as "the same". */
    static final int SAME_BYTES = 32;
    static final double SAME_RATIO = 0.05;

    private AuthMatrix() { }

    /**
     * @param baseline  the baseline profile's response, or null if it was not sent
     * @param other     the response for another column
     * @param anonymous true when {@code other} was sent with no credentials
     */
    public static Verdict judge(Observation baseline, Observation other, boolean anonymous) {
        if (other == null || other.status() < 0) {
            return Verdict.ERROR;
        }
        if (other.denied()) {
            return Verdict.ENFORCED;
        }
        if (!other.success()) {
            return Verdict.INCONCLUSIVE; // 3xx/4xx/5xx other than 401/403: e.g. a 404 for every user
        }
        if (baseline == null || !baseline.success()) {
            return anonymous ? Verdict.NO_AUTH_NEEDED : Verdict.DIFFERS;
        }
        if (similar(baseline.length(), other.length())) {
            return anonymous ? Verdict.NO_AUTH_NEEDED : Verdict.SAME_AS_BASELINE;
        }
        return Verdict.DIFFERS;
    }

    static boolean similar(int a, int b) {
        int diff = Math.abs(a - b);
        return diff <= SAME_BYTES || diff <= SAME_RATIO * Math.max(a, b);
    }

    /** The most interesting verdict of a row, for sorting and highlighting. */
    public static Verdict worst(Collection<Verdict> verdicts) {
        Verdict worst = Verdict.BASELINE;
        for (Verdict v : verdicts) {
            if (v != null && v.ordinal() > worst.ordinal()) {
                worst = v;
            }
        }
        return worst;
    }

    /**
     * Custom headers for a matrix run: credential headers would override every
     * profile and make all columns identical, so {@code Authorization},
     * {@code Proxy-Authorization}, {@code Cookie} and every header a profile sets
     * are removed. Returns the remaining headers.
     */
    public static Map<String, String> withoutCredentialHeaders(Map<String, String> headers,
                                                               Collection<AuthValues> profiles) {
        Set<String> drop = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        drop.addAll(Set.of("authorization", "proxy-authorization", "cookie"));
        for (AuthValues values : profiles) {
            drop.addAll(values.headers().keySet());
        }
        Map<String, String> kept = new LinkedHashMap<>();
        headers.forEach((name, value) -> {
            if (!drop.contains(name.toLowerCase(Locale.ROOT))) {
                kept.put(name, value);
            }
        });
        return kept;
    }
}
