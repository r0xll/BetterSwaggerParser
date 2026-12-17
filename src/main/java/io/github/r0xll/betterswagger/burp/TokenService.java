package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.r0xll.betterswagger.core.AuthProfile;
import io.github.r0xll.betterswagger.core.OAuth2Client;
import io.github.r0xll.betterswagger.core.SpecException;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * Obtains OAuth 2.0 tokens through Burp's networking (BApp rule 5). Every method
 * blocks on the network, so callers are background threads, never the EDT (rule 3).
 *
 * <p>When a bulk run meets a 401, {@link #refreshAfter401} refreshes the profile's
 * token once for all sending threads: a thread whose request carried an older token
 * just picks up the newer one, and a profile is refreshed at most once per
 * {@link #MIN_REFRESH_INTERVAL_MILLIS}, so a 401 that a fresh token does not fix
 * (the endpoint really refuses this user) cannot cause a refresh storm.
 * New tokens are handed to {@code onUpdate} (which applies them on the EDT). Tokens
 * are never logged.
 */
final class TokenService {

    static final long MIN_REFRESH_INTERVAL_MILLIS = 30_000;

    /** Sends a token request (Burp's networking in production, a fake in tests). */
    interface Transport {
        /** Returns {status, body}; status -1 when there was no response. */
        Object[] post(String url, Map<String, String> headers, String body);
    }

    private record State(AuthProfile profile, long refreshedAt) { }

    private final Transport transport;
    private final Consumer<AuthProfile> onUpdate;
    private final LongSupplier clock;
    private final java.util.function.UnaryOperator<String> noResponseHint;
    private final Map<String, State> latest = new ConcurrentHashMap<>();
    private final Map<String, Object> locks = new ConcurrentHashMap<>();

    TokenService(NetworkSettings network, Consumer<AuthProfile> onUpdate) {
        this(burpTransport(network), onUpdate, System::currentTimeMillis, network::noResponseHint);
    }

    TokenService(Transport transport, Consumer<AuthProfile> onUpdate, LongSupplier clock) {
        this(transport, onUpdate, clock, url -> "");
    }

    private TokenService(Transport transport, Consumer<AuthProfile> onUpdate, LongSupplier clock,
                         java.util.function.UnaryOperator<String> noResponseHint) {
        this.transport = transport;
        this.onUpdate = onUpdate;
        this.clock = clock;
        this.noResponseHint = noResponseHint;
    }

    /** Token requests carry client secrets and passwords: upstream TLS is verified unless the user opted out. */
    private static Transport burpTransport(NetworkSettings network) {
        return (url, headers, body) -> {
            HttpRequest request = HttpRequest.httpRequestFromUrl(url).withMethod("POST");
            for (Map.Entry<String, String> h : headers.entrySet()) {
                request = request.withHeader(h.getKey(), h.getValue());
            }
            HttpRequestResponse rr;
            try {
                rr = network.send(request.withBody(body));
            } catch (RuntimeException e) {
                return new Object[]{-1, ""};
            }
            if (rr == null || !rr.hasResponse()) {
                return new Object[]{-1, ""};
            }
            return new Object[]{(int) rr.response().statusCode(), rr.response().bodyToString()};
        };
    }

    /**
     * A new token without the user: the refresh-token grant when a refresh token is
     * held (falling back to the profile's own grant if the server rejects it), else
     * the client-credentials or password grant.
     *
     * @throws SpecException when no token could be obtained (message is safe to show)
     */
    AuthProfile refresh(AuthProfile p) {
        if (!p.type().isOAuth2()) {
            throw new SpecException("Not an OAuth 2.0 profile.");
        }
        if (!p.refreshToken().isEmpty()) {
            try {
                return publish(p, request(p, OAuth2Client.refreshRequestBody(p)));
            } catch (SpecException e) {
                if (p.type() == AuthProfile.Type.OAUTH2_AUTH_CODE) {
                    throw new SpecException("Refresh failed (" + e.getMessage() + "): authorize again.");
                }
                // client credentials / password: the primary grant still works
            }
        }
        if (p.type() == AuthProfile.Type.OAUTH2_AUTH_CODE) {
            throw new SpecException("No refresh token: authorize in the browser again (Get token).");
        }
        return publish(p, request(p, OAuth2Client.requestBody(p)));
    }

    /** Exchange an authorization code (with its PKCE verifier) for tokens. */
    AuthProfile exchangeCode(AuthProfile p, String code, String verifier) {
        return publish(p, request(p, OAuth2Client.authCodeRequestBody(p, code, verifier)));
    }

    /**
     * Called by a sending thread whose request with {@code staleAccessToken} got a
     * 401. Returns the profile with a token to retry with, or null when retrying is
     * pointless (no silent refresh possible, or the token is already fresh).
     */
    AuthProfile refreshAfter401(AuthProfile p, String staleAccessToken) {
        if (!p.type().isOAuth2() || !p.canRefreshSilently()) {
            return null;
        }
        synchronized (locks.computeIfAbsent(p.name(), k -> new Object())) {
            State s = latest.get(p.name());
            AuthProfile current = s == null ? p : s.profile();
            long now = clock.getAsLong();
            if (!current.accessToken().equals(staleAccessToken) && !current.accessToken().isEmpty()) {
                return current; // another thread refreshed already: retry with that token
            }
            if (s != null && now - s.refreshedAt() < MIN_REFRESH_INTERVAL_MILLIS) {
                return null; // just refreshed and still refused: a real 401
            }
            try {
                return refresh(current);
            } catch (SpecException e) {
                latest.put(p.name(), new State(current, now)); // do not hammer a failing token endpoint
                return null;
            }
        }
    }

    private OAuth2Client.Token request(AuthProfile p, String body) {
        String url = p.tokenUrl();
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            throw new SpecException("The token URL must start with http:// or https://");
        }
        Object[] response = transport.post(url, OAuth2Client.requestHeaders(p), body);
        int status = (Integer) response[0];
        if (status < 0) {
            throw new SpecException("No response from the token endpoint." + noResponseHint.apply(url));
        }
        try {
            return OAuth2Client.parseResponse((String) response[1], clock.getAsLong());
        } catch (SpecException e) {
            throw new SpecException("HTTP " + status + ": " + e.getMessage());
        }
    }

    private AuthProfile publish(AuthProfile p, OAuth2Client.Token token) {
        String refresh = token.refreshToken().isEmpty() ? p.refreshToken() : token.refreshToken(); // keep unless rotated
        AuthProfile updated = p.withTokens(token.accessToken(), token.expiresAtMillis(), refresh);
        latest.put(p.name(), new State(updated, clock.getAsLong()));
        onUpdate.accept(updated);
        return updated;
    }
}
