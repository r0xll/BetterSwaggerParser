package io.github.r0xll.betterswagger.core;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;

/**
 * A named set of credentials applied to every request: a bearer token or JWT,
 * Basic credentials, an API key in a header, query parameter or cookie, or an
 * OAuth 2.0 token obtained with the client-credentials, password or
 * authorization-code (PKCE) grant. Immutable; tokens are attached with
 * {@link #withToken} / {@link #withTokens}.
 */
public record AuthProfile(String name, Type type,
                          String token,
                          String username, String password,
                          String keyName, KeyLocation keyLocation, String keyValue,
                          String tokenUrl, String clientId, String clientSecret, String scope,
                          boolean clientAuthInHeader,
                          String accessToken, long expiresAtMillis,
                          String refreshToken, String authorizeUrl, String redirectUri) {

    /** Refresh this long before the stated expiry, so a token does not lapse mid-request. */
    public static final long EXPIRY_SKEW_MILLIS = 30_000;

    public enum Type {
        NONE("None"), BEARER("Bearer token / JWT"), BASIC("Basic"), API_KEY("API key"),
        OAUTH2_CLIENT_CREDENTIALS("OAuth 2.0 client credentials"), OAUTH2_PASSWORD("OAuth 2.0 password"),
        OAUTH2_AUTH_CODE("OAuth 2.0 authorization code + PKCE");

        private final String label;

        Type(String label) {
            this.label = label;
        }

        @Override
        public String toString() {
            return label;
        }

        public boolean isOAuth2() {
            return this == OAUTH2_CLIENT_CREDENTIALS || this == OAUTH2_PASSWORD || this == OAUTH2_AUTH_CODE;
        }
    }

    public enum KeyLocation { HEADER, QUERY, COOKIE }

    public AuthProfile {
        name = blankToDefault(name, "profile");
        type = type == null ? Type.NONE : type;
        token = nullToEmpty(token);
        username = nullToEmpty(username);
        password = nullToEmpty(password);
        keyName = nullToEmpty(keyName);
        keyLocation = keyLocation == null ? KeyLocation.HEADER : keyLocation;
        keyValue = nullToEmpty(keyValue);
        tokenUrl = nullToEmpty(tokenUrl);
        clientId = nullToEmpty(clientId);
        clientSecret = nullToEmpty(clientSecret);
        scope = nullToEmpty(scope);
        accessToken = nullToEmpty(accessToken);
        refreshToken = nullToEmpty(refreshToken);
        authorizeUrl = nullToEmpty(authorizeUrl);
        redirectUri = nullToEmpty(redirectUri);
    }

    /** Profiles without refresh token or authorization-code settings. */
    public AuthProfile(String name, Type type, String token, String username, String password, String keyName,
                       KeyLocation keyLocation, String keyValue, String tokenUrl, String clientId,
                       String clientSecret, String scope, boolean clientAuthInHeader, String accessToken,
                       long expiresAtMillis) {
        this(name, type, token, username, password, keyName, keyLocation, keyValue, tokenUrl, clientId,
                clientSecret, scope, clientAuthInHeader, accessToken, expiresAtMillis, "", "", "");
    }

    public static AuthProfile of(String name, Type type) {
        return new AuthProfile(name, type, "", "", "", "", KeyLocation.HEADER, "", "", "", "", "", false, "", 0);
    }

    /** The same profile with a new access token (the refresh token is kept). */
    public AuthProfile withToken(String newToken, long newExpiresAtMillis) {
        return withTokens(newToken, newExpiresAtMillis, refreshToken);
    }

    /** The same profile with a new access token and refresh token (empty keeps none). */
    public AuthProfile withTokens(String newToken, long newExpiresAtMillis, String newRefreshToken) {
        return new AuthProfile(name, type, token, username, password, keyName, keyLocation, keyValue,
                tokenUrl, clientId, clientSecret, scope, clientAuthInHeader, newToken, newExpiresAtMillis,
                newRefreshToken, authorizeUrl, redirectUri);
    }

    /** The same profile with authorization-code settings. */
    public AuthProfile withAuthorization(String newAuthorizeUrl, String newRedirectUri) {
        return new AuthProfile(name, type, token, username, password, keyName, keyLocation, keyValue,
                tokenUrl, clientId, clientSecret, scope, clientAuthInHeader, accessToken, expiresAtMillis,
                refreshToken, newAuthorizeUrl, newRedirectUri);
    }

    /** True for an OAuth 2.0 profile whose token is missing, expired or about to expire. */
    public boolean needsToken(long nowMillis) {
        return type.isOAuth2() && (accessToken.isEmpty()
                || (expiresAtMillis > 0 && nowMillis >= expiresAtMillis - EXPIRY_SKEW_MILLIS));
    }

    /**
     * True when a new token can be obtained without the user: with a refresh token,
     * or by the client-credentials / password grant. An authorization-code profile
     * without a refresh token needs the browser again.
     */
    public boolean canRefreshSilently() {
        return type.isOAuth2() && (!refreshToken.isEmpty() || type != Type.OAUTH2_AUTH_CODE);
    }

    /** The headers / query / cookies this profile adds to a request. */
    public AuthValues values() {
        return switch (type) {
            case NONE -> AuthValues.NONE;
            case BEARER -> token.isEmpty() ? AuthValues.NONE : AuthValues.header("Authorization", bearer(token));
            case BASIC -> AuthValues.header("Authorization", "Basic " + Base64.getEncoder()
                    .encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8)));
            case API_KEY -> {
                if (keyName.isEmpty()) {
                    yield AuthValues.NONE;
                }
                yield switch (keyLocation) {
                    case HEADER -> new AuthValues(Map.of(keyName, keyValue), Map.of(), Map.of());
                    case QUERY -> new AuthValues(Map.of(), Map.of(keyName, keyValue), Map.of());
                    case COOKIE -> new AuthValues(Map.of(), Map.of(), Map.of(keyName, keyValue));
                };
            }
            case OAUTH2_CLIENT_CREDENTIALS, OAUTH2_PASSWORD, OAUTH2_AUTH_CODE -> accessToken.isEmpty()
                    ? AuthValues.NONE : AuthValues.header("Authorization", bearer(accessToken));
        };
    }

    /** Accept a token pasted with or without its "Bearer " prefix. */
    private static String bearer(String t) {
        String trimmed = t.trim();
        return trimmed.toLowerCase(Locale.ROOT).startsWith("bearer ") ? trimmed : "Bearer " + trimmed;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String blankToDefault(String s, String fallback) {
        return s == null || s.isBlank() ? fallback : s.trim();
    }
}
