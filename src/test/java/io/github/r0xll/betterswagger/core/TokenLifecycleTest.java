package io.github.r0xll.betterswagger.core;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Refresh tokens, authorization code + PKCE, expiry skew. */
class TokenLifecycleTest {

    private static AuthProfile code() {
        return AuthProfile.of("u", AuthProfile.Type.OAUTH2_AUTH_CODE)
                .withAuthorization("https://idp.example.com/authorize?tenant=a", "https://app.example.com/cb");
    }

    private static AuthProfile withClient(AuthProfile p) {
        return new AuthProfile(p.name(), p.type(), "", "", "", "", null, "", "https://idp.example.com/token",
                "spa", "", "openid profile", false, p.accessToken(), p.expiresAtMillis(), p.refreshToken(),
                p.authorizeUrl(), p.redirectUri());
    }

    @Test
    void pkceMatchesTheRfcVector() {
        // RFC 7636 appendix B
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                OAuth2Client.challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        OAuth2Client.Pkce a = OAuth2Client.newPkce(new SecureRandom());
        OAuth2Client.Pkce b = OAuth2Client.newPkce(new SecureRandom());
        assertEquals(43, a.verifier().length());
        assertTrue(a.verifier().matches("[A-Za-z0-9_-]+"));
        assertNotEquals(a.state(), b.state());
        assertEquals(OAuth2Client.challenge(a.verifier()), a.challenge());
    }

    @Test
    void authorizationUrl() {
        OAuth2Client.Pkce pkce = new OAuth2Client.Pkce("v", "c", "s1");
        assertEquals("https://idp.example.com/authorize?tenant=a&response_type=code&client_id=spa"
                        + "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid+profile&state=s1"
                        + "&code_challenge=c&code_challenge_method=S256",
                OAuth2Client.authorizationUrl(withClient(code()), pkce));
        AuthProfile bad = withClient(code()).withAuthorization("javascript:alert(1)", "");
        assertThrows(SpecException.class, () -> OAuth2Client.authorizationUrl(bad, pkce));
    }

    @Test
    void pastedRedirects() {
        assertEquals("abc/123", OAuth2Client.parseRedirect(
                "https://app.example.com/cb?code=abc%2F123&state=s1", "s1"));
        assertEquals("frag", OAuth2Client.parseRedirect("https://app.example.com/cb#code=frag&state=s1", "s1"));
        assertEquals("bare-code", OAuth2Client.parseRedirect("  bare-code ", "s1"));
        assertEquals("q", OAuth2Client.parseRedirect("code=q&state=s1", "s1"));
        SpecException mismatch = assertThrows(SpecException.class,
                () -> OAuth2Client.parseRedirect("https://x/cb?code=a&state=other", "s1"));
        assertTrue(mismatch.getMessage().contains("state"));
        SpecException denied = assertThrows(SpecException.class,
                () -> OAuth2Client.parseRedirect("https://x/cb?error=access_denied&error_description=no%0Away", "s1"));
        assertEquals("Authorization failed: access_denied (no way)", denied.getMessage());
        assertThrows(SpecException.class, () -> OAuth2Client.parseRedirect("https://x/cb?state=s1", "s1"));
        assertThrows(SpecException.class, () -> OAuth2Client.parseRedirect("https://x/cb?code=a%0D%0AX&state=s1", "s1"));
        assertThrows(SpecException.class, () -> OAuth2Client.parseRedirect("", "s1"));
    }

    @Test
    void grantBodies() {
        AuthProfile p = withClient(code()).withTokens("at", 0, "rt+/=");
        assertEquals("grant_type=refresh_token&refresh_token=rt%2B%2F%3D&client_id=spa",
                OAuth2Client.refreshRequestBody(p));
        assertEquals("grant_type=authorization_code&code=c+1&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb"
                + "&code_verifier=ver&client_id=spa", OAuth2Client.authCodeRequestBody(p, "c 1", "ver"));
    }

    @Test
    void refreshTokenIsParsedAndValidated() {
        OAuth2Client.Token t = OAuth2Client.parseResponse(
                "{\"access_token\":\"a\",\"refresh_token\":\"r1\",\"expires_in\":60}", 0);
        assertEquals("r1", t.refreshToken());
        assertEquals(60_000, t.expiresAtMillis());
        assertEquals("", OAuth2Client.parseResponse("{\"access_token\":\"a\",\"refresh_token\":\"r\\n1\"}", 0)
                .refreshToken(), "a refresh token with a line break is dropped");
    }

    @Test
    void expirySkewAndSilentRefresh() {
        AuthProfile cc = AuthProfile.of("c", AuthProfile.Type.OAUTH2_CLIENT_CREDENTIALS).withToken("t", 100_000);
        assertFalse(cc.needsToken(69_999));
        assertTrue(cc.needsToken(70_000), "refreshed 30 s before expiry");
        assertTrue(cc.canRefreshSilently());
        assertFalse(code().canRefreshSilently(), "authorization code needs the browser...");
        assertTrue(code().withTokens("a", 0, "r").canRefreshSilently(), "...unless a refresh token is held");
        assertFalse(AuthProfile.of("b", AuthProfile.Type.BEARER).canRefreshSilently());
    }

    @Test
    void stateCodecKeepsLifecycleFields() {
        AuthProfile p = withClient(code()).withTokens("at", 123, "rt");
        AuthProfile back = StateCodec.profilesFromJson(StateCodec.profilesToJson(List.of(p))).get(0);
        assertEquals(p, back);
    }
}
