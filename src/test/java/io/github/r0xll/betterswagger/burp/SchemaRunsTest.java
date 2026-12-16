package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import io.github.r0xll.betterswagger.core.ApiSpec;
import io.github.r0xll.betterswagger.core.Endpoint;
import io.github.r0xll.betterswagger.core.MassAssignment;
import io.github.r0xll.betterswagger.core.ResponseValidator;
import io.github.r0xll.betterswagger.core.SpecLoader;
import io.github.r0xll.betterswagger.core.SpecParser;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Response checks behind the Note column and the passive response-schema issue. */
class SchemaRunsTest {

    private static final String SPEC = """
            {"openapi":"3.0.3","info":{"title":"t","version":"1"},
             "servers":[{"url":"https://api.example.com/v2"}],
             "paths":{
               "/users":{"post":{
                 "requestBody":{"content":{"application/json":{"schema":{"type":"object",
                   "properties":{"name":{"type":"string","maxLength":5}}}}}},
                 "responses":{"201":{"description":"x","content":{"application/json":{"schema":{"type":"object",
                   "properties":{"name":{"type":"string"},"role":{"type":"string","enum":["user","admin"]}}}}}}}}},
               "/users/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],
                 "responses":{"200":{"description":"x","content":{"application/json":{"schema":{"type":"object",
                   "properties":{"name":{"type":"string"}}}}}}}}}}}
            """;

    private static ApiSpec spec() {
        return new SpecParser().parse(new SpecLoader().load(SPEC), null).spec();
    }

    private static HttpRequestResponse response(int status, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ByteArray ba = Stubs.stub(ByteArray.class, Map.of("length", a -> bytes.length, "getBytes", a -> bytes));
        HttpResponse resp = Stubs.stub(HttpResponse.class, Map.of("statusCode", a -> (short) status, "body", a -> ba));
        return Stubs.stub(HttpRequestResponse.class, Map.of("hasResponse", a -> true, "response", a -> resp));
    }

    @Test
    void notesForEachKindOfRun() {
        List<Endpoint> eps = spec().endpoints();
        Endpoint get = eps.stream().filter(e -> e.method().equals("GET")).findFirst().orElseThrow();
        Endpoint post = eps.stream().filter(e -> e.method().equals("POST")).findFirst().orElseThrow();

        assertEquals("schema: 1 undocumented property (apiKey)",
                TestRuns.schemaCheck(get).apply(response(200, "{\"name\":\"a\",\"apiKey\":\"k\"}")));
        assertEquals("", TestRuns.schemaCheck(get).apply(response(200, "{\"name\":\"a\"}")));

        assertEquals("5xx: unhandled input", TestRuns.negativeVerdict(500));
        assertEquals("2xx: invalid input accepted", TestRuns.negativeVerdict(201));
        assertEquals("", TestRuns.negativeVerdict(400));

        MassAssignment.Probe probe = MassAssignment.build(post, eps, false);
        assertEquals("admin", probe.values().get("role").asText());
        assertEquals("reflected: role=admin",
                TestRuns.massVerdict(probe, response(201, "{\"name\":\"a\",\"role\":\"admin\"}")));
        assertEquals("2xx: accepted; re-read the resource to confirm",
                TestRuns.massVerdict(probe, response(201, "{\"name\":\"a\",\"role\":\"user\"}")));
        assertEquals("", TestRuns.massVerdict(probe, response(422, "{}")));
    }

    @Test
    void passiveCheckScopeAndEscaping() {
        ApiSpec spec = spec();
        LoadedSpec.Current c = LoadedSpec.build(spec, "https://API.example.com/v2");
        assertTrue(c.serves("api.example.com", 443, true));
        assertFalse(c.serves("api.example.com", 80, false));
        assertFalse(c.serves("other.example.com", 443, true));
        assertNull(LoadedSpec.build(spec, "not a url"));
        assertNull(LoadedSpec.build(null, "https://api.example.com"));
        assertEquals("/users/{id}", c.matcher().match("GET", "/v2/users/7").path());

        Endpoint get = c.matcher().match("GET", "/v2/users/7");
        ResponseValidator.Report r = ResponseValidator.check(get, 200,
                "{\"name\":\"a\",\"<img src=x onerror=alert(1)>\":1,\"password\":\"p\"}".getBytes(StandardCharsets.UTF_8));
        String html = ResponseSchemaCheck.detail(get, r.issues(), r.truncated());
        assertFalse(html.contains("<img"), html);
        assertTrue(html.contains("&lt;img src=x onerror=alert(1)&gt;"), html);
        assertTrue(html.contains("<code>$.password</code>: undocumented property (name suggests sensitive data)"), html);
        assertTrue(html.contains("<b>GET /users/{id}</b>"), html);
    }
}
