package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import io.github.r0xll.betterswagger.core.Endpoint;
import io.github.r0xll.betterswagger.core.ResponseValidator;

import java.util.List;

/**
 * Passive check: a JSON response from the loaded API that carries properties its
 * document does not describe (or returns write-only ones, such as a password).
 * Uses only the response Burp already has; sends nothing (BApp rule 5). The
 * response body is untrusted, so property names are escaped in the issue's HTML.
 */
final class ResponseSchemaCheck implements PassiveScanCheck {

    static final String NAME = "API response contains undocumented data";
    private static final int MAX_LISTED = 20;

    private final LoadedSpec spec;

    ResponseSchemaCheck(LoadedSpec spec) {
        this.spec = spec;
    }

    @Override
    public String checkName() {
        return NAME;
    }

    @Override
    public AuditResult doCheck(HttpRequestResponse rr) {
        LoadedSpec.Current current = spec.get();
        if (current == null || rr == null || !rr.hasResponse()) {
            return AuditResult.auditResult();
        }
        HttpService service = rr.httpService();
        if (service == null || !current.serves(service.host(), service.port(), service.secure())) {
            return AuditResult.auditResult();
        }
        Endpoint endpoint = current.matcher().match(rr.request().method(), rr.request().path());
        if (endpoint == null) {
            return AuditResult.auditResult();
        }
        var body = rr.response().body();
        if (body == null || body.length() == 0 || body.length() > 2 * 1024 * 1024) {
            return AuditResult.auditResult();
        }
        ResponseValidator.Report report = ResponseValidator.check(endpoint, rr.response().statusCode(),
                body.getBytes());
        List<ResponseValidator.Issue> relevant = report.issues().stream()
                .filter(i -> i.kind() == ResponseValidator.Kind.UNDOCUMENTED
                        || i.kind() == ResponseValidator.Kind.WRITE_ONLY_RETURNED)
                .toList();
        if (relevant.isEmpty()) {
            return AuditResult.auditResult();
        }
        boolean exposure = report.exposure();
        return AuditResult.auditResult(AuditIssue.auditIssue(
                NAME,
                detail(endpoint, relevant, report.truncated()),
                "Return only the properties the client needs (explicit response DTOs / serializer allow-lists) "
                        + "and never serialise write-only fields such as passwords or secrets. Keep the API "
                        + "definition in step with what the API returns.",
                rr.request().url(),
                exposure ? AuditIssueSeverity.LOW : AuditIssueSeverity.INFORMATION,
                AuditIssueConfidence.FIRM,
                "The response was compared with the operation's documented response schema in the API "
                        + "definition loaded in the BetterSwaggerParser tab. Properties the definition does not "
                        + "describe often reveal internal or sensitive data that the client was never meant to "
                        + "see (OWASP API3:2023 Broken Object Property Level Authorization, excessive data "
                        + "exposure; CWE-213).",
                "Review the undocumented properties; if any is sensitive or internal, remove it from the response.",
                exposure ? AuditIssueSeverity.LOW : AuditIssueSeverity.INFORMATION,
                rr));
    }

    @Override
    public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue incoming) {
        boolean same = existing.name().equals(incoming.name())
                && stripQuery(existing.baseUrl()).equals(stripQuery(incoming.baseUrl()))
                && existing.detail().equals(incoming.detail());
        return same ? ConsolidationAction.KEEP_EXISTING : ConsolidationAction.KEEP_BOTH;
    }

    static String detail(Endpoint endpoint, List<ResponseValidator.Issue> issues, boolean truncated) {
        StringBuilder sb = new StringBuilder("The response to <b>")
                .append(html(endpoint.method() + " " + endpoint.path()))
                .append("</b> contains data that the API definition does not document:<ul>");
        int n = 0;
        for (ResponseValidator.Issue i : issues) {
            if (n++ >= MAX_LISTED) {
                truncated = true;
                break;
            }
            sb.append("<li><code>").append(html(i.path())).append("</code>: ").append(html(i.kind().label()));
            if (i.sensitive()) {
                sb.append(" (name suggests sensitive data)");
            }
            sb.append("</li>");
        }
        sb.append("</ul>");
        if (truncated) {
            sb.append("Further differences were not listed.");
        }
        return sb.toString();
    }

    static String html(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            switch (c) {
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '&' -> out.append("&amp;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> out.append(c < 0x20 ? ' ' : c);
            }
        }
        return out.toString();
    }

    private static String stripQuery(String url) {
        if (url == null) {
            return "";
        }
        int q = url.indexOf('?');
        return q < 0 ? url : url.substring(0, q);
    }
}
