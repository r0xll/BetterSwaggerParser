package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * How the extension makes its own requests: fetching a definition from a URL,
 * external {@code $ref} documents, WCF example bodies and OAuth 2.0 tokens. These
 * carry documents and credentials into the extension, so upstream TLS certificates
 * are verified by default (an interceptor cannot swap the document or read the
 * client secret). Lab targets with self-signed certificates can turn verification
 * off in Settings &gt; Extensions; the choice is a user preference.
 *
 * <p>Requests the user sends to the target (Repeater, Intruder, bulk runs, the
 * auth matrix) are tests of that target and keep Burp's own behaviour.
 */
final class NetworkSettings {

    static final String VERIFY_TLS_KEY = "verifyUpstreamTls";

    private final MontoyaApi api;
    private volatile boolean verifyTls;

    NetworkSettings(MontoyaApi api) {
        this.api = api;
        Boolean saved = null;
        try {
            saved = api.persistence().preferences().getBoolean(VERIFY_TLS_KEY);
        } catch (RuntimeException e) {
            api.logging().logToError("Could not read the TLS verification preference", e);
        }
        this.verifyTls = saved == null || saved;
    }

    boolean verifyTls() {
        return verifyTls;
    }

    void setVerifyTls(boolean verify) {
        verifyTls = verify;
        try {
            api.persistence().preferences().setBoolean(VERIFY_TLS_KEY, verify);
        } catch (RuntimeException e) {
            api.logging().logToError("Could not save the TLS verification preference", e);
        }
    }

    RequestOptions options() {
        RequestOptions options = RequestOptions.requestOptions();
        return verifyTls ? options.withUpstreamTLSVerification() : options;
    }

    /** Send one of the extension's own requests (worker thread only). */
    HttpRequestResponse send(HttpRequest request) {
        return api.http().sendRequest(request, options());
    }

    /** Appended to "no response" errors for https URLs while verification is on. */
    String noResponseHint(String url) {
        if (!verifyTls || url == null || !url.regionMatches(true, 0, "https://", 0, 8)) {
            return "";
        }
        return " If the server uses a self-signed or otherwise untrusted certificate, turn off certificate "
                + "verification under Settings > Extensions > BetterSwaggerParser.";
    }
}
