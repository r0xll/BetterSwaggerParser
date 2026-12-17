package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.intruder.HttpRequestTemplate;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;
import io.github.r0xll.betterswagger.core.AuthValues;
import io.github.r0xll.betterswagger.core.Endpoint;
import io.github.r0xll.betterswagger.core.RequestBuilder;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * Bridges the Burp-independent {@link RequestBuilder} output into Montoya HTTP
 * objects and the various "send to" destinations. All network I/O goes through
 * Burp's own networking ({@code api.http()}) so upstream proxies and session
 * handling rules are honoured (BApp rule 5). Bulk operations are expected to be
 * invoked from {@link BackgroundWorker}, never the EDT (BApp rule 3).
 */
final class RequestDispatcher {

    private final MontoyaApi api;
    private final RequestBuilder builder = new RequestBuilder();

    RequestDispatcher(MontoyaApi api) {
        this.api = api;
    }

    HttpRequest toHttpRequest(Endpoint endpoint, String baseUrl, Map<String, String> headers, AuthValues auth) {
        RequestBuilder.BuiltRequest built = builder.build(endpoint, baseUrl, headers, auth);
        HttpService service = HttpService.httpService(built.host, built.port, built.secure);
        ByteArray bytes = ByteArray.byteArray(built.raw.getBytes(StandardCharsets.UTF_8));
        return HttpRequest.httpRequest(service, bytes);
    }

    void sendToRepeater(HttpRequest request, String name) {
        api.repeater().sendToRepeater(request, name);
    }

    void sendToIntruder(HttpRequest request) {
        api.intruder().sendToIntruder(request);
    }

    /**
     * Send to Intruder with every parameter and body-field value already marked as a
     * payload position (auth and custom headers are left alone). Returns the number
     * of positions; with none, Burp's own defaults apply.
     */
    int sendToIntruderWithPositions(Endpoint endpoint, String baseUrl, Map<String, String> headers,
                                    AuthValues auth, String tabName) {
        RequestBuilder.BuiltRequest built = builder.build(endpoint, baseUrl, headers, auth, true);
        HttpService service = HttpService.httpService(built.host, built.port, built.secure);
        ByteArray bytes = ByteArray.byteArray(built.raw.getBytes(StandardCharsets.UTF_8));
        if (built.positions.isEmpty()) {
            api.intruder().sendToIntruder(HttpRequest.httpRequest(service, bytes), tabName);
            return 0;
        }
        List<Range> ranges = built.positions.stream().map(r -> Range.range(r[0], r[1])).toList();
        api.intruder().sendToIntruder(service, HttpRequestTemplate.httpRequestTemplate(bytes, ranges), tabName);
        return ranges.size();
    }

    void sendToOrganizer(HttpRequest request) {
        api.organizer().sendToOrganizer(request);
    }

    /** Issue requests through Burp networking to populate the site map (rule 5). */
    void populateSiteMap(List<HttpRequest> requests) {
        for (HttpRequest request : requests) {
            if (Thread.currentThread().isInterrupted()) {
                return;
            }
            var rr = api.http().sendRequest(request);
            api.siteMap().add(rr);
        }
    }

    /**
     * Queue requests into a Burp active audit (Burp Suite Professional only).
     * Returns null if active scanning is unavailable in the running edition.
     */
    Audit startActiveAudit(List<HttpRequest> requests) {
        AuditConfiguration config =
                AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS);
        Audit audit = api.scanner().startAudit(config);
        for (HttpRequest request : requests) {
            audit.addRequest(request);
        }
        return audit;
    }
}
