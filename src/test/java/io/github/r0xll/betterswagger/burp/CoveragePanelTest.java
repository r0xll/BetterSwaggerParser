package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.proxy.Proxy;
import burp.api.montoya.proxy.ProxyHistoryFilter;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import io.github.r0xll.betterswagger.core.ApiSpec;
import io.github.r0xll.betterswagger.core.Coverage;
import io.github.r0xll.betterswagger.core.Endpoint;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import javax.swing.SwingUtilities;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** The Coverage tab reads Proxy history through a filter and keeps nothing. */
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class CoveragePanelTest {

    static {
        System.setProperty("java.awt.headless", "true");
    }

    private static ProxyHttpRequestResponse item(String host, int port, String method, String path, int status) {
        HttpService service = Stubs.stub(HttpService.class, Map.of("host", a -> host, "port", a -> port));
        HttpRequest request = Stubs.stub(HttpRequest.class, Map.of("method", a -> method, "path", a -> path));
        HttpResponse response = Stubs.stub(HttpResponse.class, Map.of("statusCode", a -> (short) status));
        return Stubs.stub(ProxyHttpRequestResponse.class, Map.of("httpService", a -> service,
                "finalRequest", a -> request, "hasResponse", a -> status > 0, "response", a -> response));
    }

    @Test
    void analyzesOnlyTheTargetAndKeepsNothing() throws Exception {
        List<ProxyHttpRequestResponse> history = List.of(
                item("api.example.com", 443, "GET", "/v2/users/42", 200),
                item("api.example.com", 443, "POST", "/v2/admin/impersonate", 200),
                item("API.example.com", 443, "GET", "/v1/users/42", 200),
                item("api.example.com", 8443, "GET", "/v2/debug", 200),      // other port
                item("cdn.example.com", 443, "GET", "/v2/secret", 200));     // other host
        List<Boolean> kept = new ArrayList<>();
        Proxy proxy = Stubs.stub(Proxy.class, Map.of("history", a -> {
            ProxyHistoryFilter filter = (ProxyHistoryFilter) a[0];
            List<ProxyHttpRequestResponse> out = new ArrayList<>();
            for (ProxyHttpRequestResponse h : history) {
                boolean keep = filter.matches(h);
                kept.add(keep);
                if (keep) {
                    out.add(h);
                }
            }
            return out;
        }));
        Logging logging = Stubs.stub(Logging.class, Map.of());
        MontoyaApi api = Stubs.stub(MontoyaApi.class, Map.of("proxy", a -> proxy, "logging", a -> logging));
        BackgroundWorker worker = new BackgroundWorker(api);
        ApiSpec spec = new ApiSpec(ApiSpec.Version.OPENAPI_3_0, "t", List.of("https://api.example.com/v2"),
                List.of(new Endpoint("GET", "/users/{id}", "", List.of(), List.of(), null, null),
                        new Endpoint("DELETE", "/users/{id}", "", List.of(), List.of(), null, null)));
        List<String> errors = new ArrayList<>();
        CoveragePanel.Host host = new CoveragePanel.Host() {
            @Override public ApiSpec spec() { return spec; }
            @Override public String baseUrl() { return "https://api.example.com/v2"; }
            @Override public void addEndpoints(List<Endpoint> endpoints) { }
            @Override public void selectEndpoints(List<Endpoint> endpoints) { }
            @Override public void sendProbes(List<Coverage.Probe> probes) { }
            @Override public void error(String message) { errors.add(message); }
        };
        CoveragePanel[] panel = new CoveragePanel[1];
        SwingUtilities.invokeAndWait(() -> {
            panel[0] = new CoveragePanel(api, worker, host);
            panel[0].analyze();
        });
        String summary = "";
        for (int i = 0; i < 200 && !summary.contains("request(s)"); i++) {
            Thread.sleep(25);
            String[] s = new String[1];
            SwingUtilities.invokeAndWait(() -> s[0] = panel[0].summaryText());
            summary = s[0];
        }
        worker.shutdown();
        assertTrue(errors.isEmpty(), errors.toString());
        assertEquals(List.of(false, false, false, false, false), kept, "the filter must not retain history items");
        assertTrue(summary.startsWith("3 request(s) to api.example.com (of 5 in history)"), summary);
        List<Coverage.Row> rows = new ArrayList<>();
        SwingUtilities.invokeAndWait(() -> {
            for (int i = 0; i < panel[0].rowCount(); i++) {
                rows.add(panel[0].rowAt(i));
            }
        });
        assertTrue(rows.stream().anyMatch(r -> r.kind() == Coverage.Kind.SHADOW && r.path().equals("/admin/impersonate")));
        assertTrue(rows.stream().anyMatch(r -> r.kind() == Coverage.Kind.OTHER_VERSION));
        assertTrue(rows.stream().anyMatch(r -> r.kind() == Coverage.Kind.NOT_EXERCISED && r.method().equals("DELETE")));
        assertTrue(rows.stream().noneMatch(r -> r.path().contains("debug") || r.path().contains("secret")));
    }
}
