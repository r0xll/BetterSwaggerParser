package io.github.r0xll.betterswagger.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class CoverageTest {

    private static Endpoint ep(String method, String path) {
        return new Endpoint(method, path, "", List.of(), List.of(), null, null);
    }

    private static final List<Endpoint> SPEC = List.of(
            ep("GET", "/users/{id}"), ep("GET", "/users"), ep("DELETE", "/users/{id}"),
            ep("GET", "/legacy/report").withDeprecated(true), ep("GET", "/legacy/export").withDeprecated(true));

    private static Coverage.Row row(Coverage.Report r, Coverage.Kind kind, String method, String path) {
        return r.rows().stream().filter(x -> x.kind() == kind && x.method().equals(method) && x.path().equals(path))
                .findFirst().orElse(null);
    }

    @Test
    void matchesDocumentedOperations() {
        Coverage c = new Coverage(SPEC, "/api/v2/");
        c.observe("GET", "/api/v2/users/42?expand=1", 200);
        c.observe("get", "/api/v2/users/7", 404);
        c.observe("GET", "/api/v2/users/", 200);
        c.observe("GET", "/api/v2/legacy/report", 200);
        Coverage.Report r = c.report();
        assertEquals(4, r.observed());
        assertEquals(4, r.matched());
        Coverage.Row byId = row(r, Coverage.Kind.EXERCISED, "GET", "/users/{id}");
        assertEquals(2, byId.hits());
        assertEquals("200 404", byId.statuses());
        assertNotNull(row(r, Coverage.Kind.NOT_EXERCISED, "DELETE", "/users/{id}"));
        assertEquals("deprecated, still answers 2xx", row(r, Coverage.Kind.EXERCISED, "GET", "/legacy/report").note());
        assertEquals("deprecated in the spec", row(r, Coverage.Kind.NOT_EXERCISED, "GET", "/legacy/export").note());
    }

    @Test
    void groupsShadowEndpoints() {
        Coverage c = new Coverage(SPEC, "/api/v2");
        c.observe("GET", "/api/v2/users/42/sessions/9f86d081884c7d65", 200);
        c.observe("GET", "/api/v2/users/43/sessions/aa86d081884c7d66", 403);
        c.observe("POST", "/api/v2/admin/impersonate", 200);
        c.observe("GET", "/api/v2/app.js", 200);
        c.observe("GET", "/static/logo.png", 200);
        c.observe("GET", "/healthz", 200);
        Coverage.Report r = c.report();
        Coverage.Row sessions = row(r, Coverage.Kind.SHADOW, "GET", "/users/{id}/sessions/{id2}");
        assertEquals(2, sessions.hits());
        assertEquals("200 403", sessions.statuses());
        assertEquals("/users/42/sessions/9f86d081884c7d65", sessions.example());
        assertEquals(List.of("id", "id2"), sessions.endpoint().parameters().stream().map(Param::name).toList());
        assertEquals("42", sessions.endpoint().parameters().get(0).exampleValue());
        assertNotNull(row(r, Coverage.Kind.SHADOW, "POST", "/admin/impersonate"));
        assertEquals(1, r.outside(), "/healthz is outside the API base path");
        assertEquals(4, r.observed(), "static files are ignored");
        assertEquals(Coverage.Kind.SHADOW, r.rows().get(0).kind(), "findings first");
    }

    @Test
    void flagsOtherApiVersions() {
        Coverage c = new Coverage(SPEC, "/api/v2");
        c.observe("GET", "/api/v1/users/42", 200);
        c.observe("GET", "/api/v3/users", 404);
        Coverage.Report r = c.report();
        Coverage.Row v1 = row(r, Coverage.Kind.OTHER_VERSION, "GET", "/api/v1/users/{id}");
        assertNotNull(v1, r.rows().toString());
        assertTrue(v1.note().startsWith("documented version: v2; outside the base path /api/v2"), v1.note());
        assertNull(v1.endpoint(), "a /api/v1 path sent under the /api/v2 base would be /api/v2/api/v1/...");
        assertNotNull(row(r, Coverage.Kind.OTHER_VERSION, "GET", "/api/v3/users"));
        assertEquals(0, r.outside());
    }

    @Test
    void otherVersionInsideTheBaseKeepsASendableEndpoint() {
        Coverage c = new Coverage(List.of(ep("GET", "/v2/users")), "/api");
        c.observe("GET", "/api/v1/users", 200);
        Coverage.Row v1 = row(c.report(), Coverage.Kind.OTHER_VERSION, "GET", "/v1/users");
        assertNotNull(v1);
        assertEquals("/v1/users", v1.endpoint().path());
    }

    @Test
    void documentedRoutesWithAssetSuffixesAreMatched() {
        Coverage c = new Coverage(List.of(ep("GET", "/openapi.json"), ep("GET", "/reports/{id}.txt")), "/api");
        c.observe("GET", "/api/openapi.json", 200);
        c.observe("GET", "/api/reports/7.txt", 200);
        c.observe("GET", "/api/app.js", 200);
        c.observe("GET", "/api/invoices/9.pdf", 200);
        Coverage.Report r = c.report();
        assertNotNull(row(r, Coverage.Kind.EXERCISED, "GET", "/openapi.json"));
        assertNotNull(row(r, Coverage.Kind.EXERCISED, "GET", "/reports/{id}.txt"));
        assertNull(row(r, Coverage.Kind.SHADOW, "GET", "/app.js"), "undocumented assets stay out");
        assertNotNull(row(r, Coverage.Kind.SHADOW, "GET", "/invoices/9.pdf"), "a .pdf route is an API: " + r.rows());
        assertEquals(3, r.observed());
    }

    @Test
    void idLikeSegments() {
        assertTrue(Coverage.idLike("1337"));
        assertTrue(Coverage.idLike("3fa85f64-5717-4562-b3fc-2c963f66afa6"));
        assertTrue(Coverage.idLike("507f1f77bcf86cd799439011"));
        assertTrue(Coverage.idLike("aB3dE5fG7hJ9kL1mN"));
        assertFalse(Coverage.idLike("users"));
        assertFalse(Coverage.idLike("v2"));
        assertFalse(Coverage.idLike("deadbeef"), "hex words without a digit stay literal");
        assertFalse(Coverage.idLike("administrators"));
    }

    @Test
    void versionProbesVaryTheBaseUrl() {
        List<Coverage.Probe> probes = Coverage.versionProbes(List.of(ep("GET", "/users")),
                "https://h.example/api/v3", 3, 100);
        assertEquals(List.of("https://h.example/api/v2", "https://h.example/api/v4", "https://h.example/api/v1"),
                probes.stream().map(Coverage.Probe::baseUrl).toList());
        assertEquals("/users", probes.get(0).endpoint().path());
    }

    @Test
    void versionProbesVaryThePath() {
        List<Coverage.Probe> probes = Coverage.versionProbes(
                List.of(ep("GET", "/v1/orders/{id}"), ep("GET", "/health")), "https://h.example", 3, 100);
        assertEquals(List.of("/v2/orders/{id}"), probes.stream().map(p -> p.endpoint().path()).toList(),
                "v1 has only v2 above it; unversioned paths are skipped");
        assertEquals(2, Coverage.versionProbes(List.of(ep("GET", "/a"), ep("GET", "/b")),
                "https://h/v5", 4, 2).size(), "overall cap");
    }

    @Test
    void groupCountIsCapped() {
        Coverage c = new Coverage(List.of(), "");
        for (int i = 0; i < Coverage.MAX_GROUPS + 50; i++) {
            c.observe("GET", "/p" + i + "x", 200);
        }
        assertEquals(Coverage.MAX_GROUPS, c.report().rows().size());
    }
}
