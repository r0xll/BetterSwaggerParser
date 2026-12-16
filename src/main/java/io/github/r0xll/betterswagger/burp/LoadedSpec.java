package io.github.r0xll.betterswagger.burp;

import io.github.r0xll.betterswagger.core.ApiSpec;
import io.github.r0xll.betterswagger.core.EndpointMatcher;

import java.net.URI;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The document loaded in the tab and its base URL, published for the passive
 * response check, which runs on Burp's scanner threads. Immutable snapshots behind
 * an atomic reference, so readers need no lock (BApp rule 3).
 */
final class LoadedSpec {

    /** What the passive check needs: where the API lives and how to find an operation. */
    record Current(String host, int port, boolean secure, EndpointMatcher matcher) {
        boolean serves(String otherHost, int otherPort, boolean otherSecure) {
            return port == otherPort && secure == otherSecure && host.equalsIgnoreCase(otherHost);
        }
    }

    private final AtomicReference<Current> current = new AtomicReference<>();

    Current get() {
        return current.get();
    }

    /** Publish the spec and base URL (EDT); clears when either is unusable. */
    void publish(ApiSpec spec, String baseUrl) {
        current.set(build(spec, baseUrl));
    }

    static Current build(ApiSpec spec, String baseUrl) {
        if (spec == null || baseUrl == null || baseUrl.isBlank()) {
            return null;
        }
        try {
            URI uri = URI.create(baseUrl.trim());
            if (uri.getHost() == null || uri.getScheme() == null) {
                return null;
            }
            boolean secure = "https".equals(uri.getScheme().toLowerCase(Locale.ROOT));
            int port = uri.getPort() != -1 ? uri.getPort() : (secure ? 443 : 80);
            return new Current(uri.getHost(), port, secure, EndpointMatcher.forBaseUrl(spec.endpoints(), baseUrl));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
