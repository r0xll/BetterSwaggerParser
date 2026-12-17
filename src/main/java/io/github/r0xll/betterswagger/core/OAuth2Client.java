package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds OAuth 2.0 token requests (RFC 6749 client-credentials, password,
 * refresh-token and authorization-code grants, the latter with PKCE, RFC 7636)
 * and parses token responses and pasted redirects. Pure: the Burp layer sends the
 * requests through Burp's own networking (BApp rule 5).
 *
 * <p>The token response comes from a server under test, so it is parsed with the
 * hardened {@link SpecLoader}, and the access token is length-capped and must not
 * contain line breaks before it is ever placed in a header.
 */
public final class OAuth2Client {

    private static final int MAX_TOKEN_LENGTH = 16 * 1024;
    private static final int MAX_ERROR_LENGTH = 200;
    private static final long MAX_EXPIRES_IN_SECONDS = 10L * 365 * 24 * 3600;

    private static final int MAX_CODE_LENGTH = 4096;

    /** A fetched token; {@code expiresAtMillis} is 0 when the server gave no lifetime; refresh token may be empty. */
    public record Token(String accessToken, long expiresAtMillis, String refreshToken) {
        public Token(String accessToken, long expiresAtMillis) {
            this(accessToken, expiresAtMillis, "");
        }
    }

    /** PKCE verifier / S256 challenge and the {@code state} value for one authorization attempt. */
    public record Pkce(String verifier, String challenge, String state) { }

    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private OAuth2Client() { }

    public static String requestBody(AuthProfile p) {
        List<String> parts = new ArrayList<>();
        if (p.type() == AuthProfile.Type.OAUTH2_PASSWORD) {
            parts.add("grant_type=password");
            parts.add("username=" + form(p.username()));
            parts.add("password=" + form(p.password()));
        } else {
            parts.add("grant_type=client_credentials");
        }
        addClient(p, parts);
        if (!p.scope().isBlank()) {
            parts.add("scope=" + form(p.scope().trim()));
        }
        return String.join("&", parts);
    }

    public static Map<String, String> requestHeaders(AuthProfile p) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/x-www-form-urlencoded");
        headers.put("Accept", "application/json");
        if (p.clientAuthInHeader()) {
            // RFC 6749 2.3.1: form-encode id and secret, then Basic-encode the pair.
            String pair = form(p.clientId()) + ":" + form(p.clientSecret());
            headers.put("Authorization", "Basic "
                    + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8)));
        }
        return headers;
    }

    /** Body of a refresh-token grant (RFC 6749 section 6); the original scope is kept by the server. */
    public static String refreshRequestBody(AuthProfile p) {
        List<String> parts = new ArrayList<>();
        parts.add("grant_type=refresh_token");
        parts.add("refresh_token=" + form(p.refreshToken()));
        addClient(p, parts);
        return String.join("&", parts);
    }

    /** Body of the authorization-code exchange (RFC 6749 section 4.1.3, RFC 7636 section 4.5). */
    public static String authCodeRequestBody(AuthProfile p, String code, String verifier) {
        List<String> parts = new ArrayList<>();
        parts.add("grant_type=authorization_code");
        parts.add("code=" + form(code));
        if (!p.redirectUri().isEmpty()) {
            parts.add("redirect_uri=" + form(p.redirectUri()));
        }
        parts.add("code_verifier=" + form(verifier));
        if (!p.clientAuthInHeader() && !p.clientId().isEmpty()) {
            parts.add("client_id=" + form(p.clientId())); // public clients always send it
        }
        if (!p.clientAuthInHeader() && !p.clientSecret().isEmpty()) {
            parts.add("client_secret=" + form(p.clientSecret()));
        }
        return String.join("&", parts);
    }

    /** A fresh verifier (32 random bytes, base64url), its S256 challenge and a random state. */
    public static Pkce newPkce(SecureRandom random) {
        byte[] v = new byte[32];
        random.nextBytes(v);
        byte[] st = new byte[16];
        random.nextBytes(st);
        String verifier = B64URL.encodeToString(v);
        return new Pkce(verifier, challenge(verifier), B64URL.encodeToString(st));
    }

    static String challenge(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return B64URL.encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /** The URL to open in the browser to start the authorization-code flow. */
    public static String authorizationUrl(AuthProfile p, Pkce pkce) {
        String base = p.authorizeUrl().trim();
        if (!base.startsWith("http://") && !base.startsWith("https://")) {
            throw new SpecException("The authorization URL must start with http:// or https://");
        }
        List<String> parts = new ArrayList<>();
        parts.add("response_type=code");
        parts.add("client_id=" + form(p.clientId()));
        if (!p.redirectUri().isEmpty()) {
            parts.add("redirect_uri=" + form(p.redirectUri()));
        }
        if (!p.scope().isBlank()) {
            parts.add("scope=" + form(p.scope().trim()));
        }
        parts.add("state=" + form(pkce.state()));
        parts.add("code_challenge=" + form(pkce.challenge()));
        parts.add("code_challenge_method=S256");
        int hash = base.indexOf('#');
        if (hash >= 0) {
            base = base.substring(0, hash);
        }
        return base + (base.contains("?") ? (base.endsWith("?") || base.endsWith("&") ? "" : "&") : "?")
                + String.join("&", parts);
    }

    /**
     * The authorization code from what the user pasted after signing in: the full
     * redirect URL, its query string, or the bare code. The {@code state} must match
     * when the paste carries one (a mismatch means another login's redirect).
     */
    public static String parseRedirect(String pasted, String expectedState) {
        String text = pasted == null ? "" : pasted.trim();
        if (text.isEmpty()) {
            throw new SpecException("Paste the URL the browser was redirected to.");
        }
        Map<String, String> params = new LinkedHashMap<>();
        if (text.contains("=")) {
            String query = text;
            int q = text.indexOf('?');
            if (q >= 0) {
                query = text.substring(q + 1);
            }
            String fragment = "";
            int hash = query.indexOf('#');
            if (hash >= 0) {
                fragment = query.substring(hash + 1);
                query = query.substring(0, hash);
            }
            parseInto(query, params);
            if (!params.containsKey("code") && !params.containsKey("error")) {
                parseInto(fragment, params);
            }
        } else {
            params.put("code", text);
        }
        if (params.containsKey("error")) {
            String description = clean(params.getOrDefault("error_description", ""));
            throw new SpecException("Authorization failed: " + clean(params.get("error"))
                    + (description.isEmpty() ? "" : " (" + description + ")"));
        }
        String state = params.get("state");
        if (state != null && expectedState != null && !state.equals(expectedState)) {
            throw new SpecException("The redirect's state does not match this login attempt: start again.");
        }
        String code = params.getOrDefault("code", "");
        if (code.isEmpty()) {
            throw new SpecException("No authorization code in the pasted text.");
        }
        if (code.length() > MAX_CODE_LENGTH || code.chars().anyMatch(c -> c < 0x20 || c == 0x7f)) {
            throw new SpecException("The authorization code is invalid.");
        }
        return code;
    }

    private static void parseInto(String query, Map<String, String> out) {
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            try {
                out.putIfAbsent(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                        URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
            } catch (IllegalArgumentException ignored) {
                // malformed escape: skip the pair
            }
        }
    }

    private static void addClient(AuthProfile p, List<String> parts) {
        if (!p.clientAuthInHeader()) {
            if (!p.clientId().isEmpty()) {
                parts.add("client_id=" + form(p.clientId()));
            }
            if (!p.clientSecret().isEmpty()) {
                parts.add("client_secret=" + form(p.clientSecret()));
            }
        }
    }

    /** Parse a token endpoint's response body. */
    public static Token parseResponse(String body, long nowMillis) {
        JsonNode root;
        try {
            root = new SpecLoader().load(body == null ? "" : body);
        } catch (SpecException e) {
            throw new SpecException("Token response is not JSON.");
        }
        if (root == null || !root.isObject()) {
            throw new SpecException("Token response is not a JSON object.");
        }
        if (root.has("error")) {
            String error = clean(root.path("error").asText(""));
            String description = clean(root.path("error_description").asText(""));
            throw new SpecException("Token endpoint returned an error: " + error
                    + (description.isEmpty() ? "" : " (" + description + ")"));
        }
        String token = root.path("access_token").asText("");
        if (token.isEmpty()) {
            throw new SpecException("Token response has no access_token.");
        }
        if (token.length() > MAX_TOKEN_LENGTH || token.indexOf('\r') >= 0 || token.indexOf('\n') >= 0) {
            throw new SpecException("Token response has an invalid access_token.");
        }
        long expiresIn = root.path("expires_in").asLong(0);
        long expiresAt = expiresIn > 0 && expiresIn <= MAX_EXPIRES_IN_SECONDS ? nowMillis + expiresIn * 1000 : 0;
        String refresh = root.path("refresh_token").asText("");
        if (refresh.length() > MAX_TOKEN_LENGTH || refresh.chars().anyMatch(c -> c < 0x20 || c == 0x7f)) {
            refresh = ""; // unusable: ignore rather than store something odd
        }
        return new Token(token, expiresAt, refresh);
    }

    private static String form(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static String clean(String s) {
        String oneLine = s.replaceAll("[\\r\\n\\t]", " ");
        return oneLine.length() > MAX_ERROR_LENGTH ? oneLine.substring(0, MAX_ERROR_LENGTH) + "..." : oneLine;
    }
}
