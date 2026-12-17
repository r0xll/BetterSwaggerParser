package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class RequestBuilderTest {

    private final SpecLoader loader = new SpecLoader();
    private final SpecParser parser = new SpecParser();
    private final RequestBuilder builder = new RequestBuilder();

    private ApiSpec parse(String fixture, String src) {
        return parser.parse(loader.load(TestSupport.fixture(fixture)), src).spec();
    }

    @Test
    void buildsGetWithPathAndQuery() {
        ApiSpec spec = parse("petstore-swagger2.json", "https://api.example.com/swagger.json");
        Endpoint getPet = spec.endpoints().stream()
                .filter(e -> e.method().equals("GET")).findFirst().orElseThrow();
        RequestBuilder.BuiltRequest req =
                builder.build(getPet, "https://api.example.com/v2", Map.of());

        assertTrue(req.raw.startsWith("GET /v2/pets/"));
        assertTrue(req.raw.contains("HTTP/1.1\r\n"));
        assertTrue(req.raw.contains("Host: api.example.com\r\n"));
        // Path param substituted (no literal {petId} left).
        assertFalse(req.raw.contains("{petId}"));
        // Security header placeholder present.
        assertTrue(req.raw.contains("X-API-Key:"));
        assertEquals("api.example.com", req.host);
        assertEquals(443, req.port);
        assertTrue(req.secure);
    }

    @Test
    void buildsPostWithBodyAndContentLength() {
        ApiSpec spec = parse("petstore-oas30.yaml", "https://api.example.com/openapi.yaml");
        Endpoint post = spec.endpoints().stream()
                .filter(e -> e.method().equals("POST")).findFirst().orElseThrow();
        RequestBuilder.BuiltRequest req =
                builder.build(post, "https://api.example.com/v3", Map.of());

        assertTrue(req.raw.startsWith("POST /v3/pets HTTP/1.1\r\n"));
        assertTrue(req.raw.contains("Content-Type: application/json"));
        assertTrue(req.raw.contains("Content-Length: "));
        assertTrue(req.raw.contains("Authorization: Bearer <token>"));
        // Body present after the blank line.
        String body = req.raw.substring(req.raw.indexOf("\r\n\r\n") + 4);
        assertTrue(body.contains("Fluffy"));
    }

    @Test
    void userHeadersOverrideSynthesized() {
        ApiSpec spec = parse("petstore-oas30.yaml", "https://api.example.com/openapi.yaml");
        Endpoint post = spec.endpoints().stream()
                .filter(e -> e.method().equals("POST")).findFirst().orElseThrow();
        RequestBuilder.BuiltRequest req = builder.build(post, "https://api.example.com/v3",
                Map.of("Authorization", "Bearer real-token-123"));
        assertTrue(req.raw.contains("Authorization: Bearer real-token-123"));
        assertFalse(req.raw.contains("Bearer <token>"));
    }

    @Test
    void headerInjectionInValuesIsStripped() {
        // A malicious example value with CRLF must not split the request.
        Endpoint evil = new Endpoint("GET", "/x", "", 
                java.util.List.of(new Param("X-Evil", Param.Location.HEADER, false, "a\r\nX-Injected: 1")),
                java.util.List.of(), null, null);
        RequestBuilder.BuiltRequest req = builder.build(evil, "https://h.example.com", Map.of());
        // The CRLF in the value must be stripped so it cannot start a new header
        // line (request smuggling / header injection). The injected sequence must
        // not appear as its own line.
        assertFalse(req.raw.contains("a\r\nX-Injected"),
                "CRLF in header value must be removed");
        assertTrue(req.raw.contains("X-Evil: aX-Injected: 1"),
                "value should be folded onto a single header line");
    }

    @Test
    void nonDefaultPortInHostHeader() {
        Endpoint ep = new Endpoint("GET", "/p", "", java.util.List.of(),
                java.util.List.of(), null, null);
        RequestBuilder.BuiltRequest req = builder.build(ep, "http://h.example.com:8080", Map.of());
        assertTrue(req.raw.contains("Host: h.example.com:8080"));
        assertEquals(8080, req.port);
        assertFalse(req.secure);
    }

    @Test
    void untrustedPathCannotBreakTheRequestLine() {
        Endpoint evil = new Endpoint("GET", "/a b\r\nX-Injected: 1/café{x}", "",
                java.util.List.of(), java.util.List.of(), null, null);
        RequestBuilder.BuiltRequest req = builder.build(evil, "https://h.example.com", Map.of());
        String requestLine = req.raw.substring(0, req.raw.indexOf("\r\n"));
        assertEquals("GET /a%20b%0D%0AX-Injected:%201/caf%C3%A9%7Bx%7D HTTP/1.1", requestLine);
        assertFalse(req.raw.contains("\r\nX-Injected: 1\r\n"));
    }

    @Test
    void invalidMethodIsRefused() {
        Endpoint evil = new Endpoint("GET / HTTP/1.1\r\nX: y\r\n", "/p", "",
                java.util.List.of(), java.util.List.of(), null, null);
        assertThrows(SpecException.class, () -> builder.build(evil, "https://h.example.com", Map.of()));
    }

    @Test
    void anonymousDropsDocumentAuth() {
        Endpoint ep = new Endpoint("GET", "/me", "me", List.of(), List.of(
                new SecurityRequirement("bearer", SecurityRequirement.Kind.HEADER, "Authorization", "Bearer <token>")),
                null, null);
        String withPlaceholders = new RequestBuilder().build(ep, "https://h", Map.of(), AuthValues.NONE).raw;
        assertTrue(withPlaceholders.contains("Authorization: Bearer <token>"));
        String anonymous = new RequestBuilder().build(ep, "https://h", Map.of(), AuthValues.ANONYMOUS).raw;
        assertFalse(anonymous.contains("Authorization"), anonymous);
    }

    private static List<String> marked(RequestBuilder.BuiltRequest built) {
        byte[] raw = built.raw.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return built.positions.stream()
                .map(r -> new String(raw, r[0], r[1] - r[0], java.nio.charset.StandardCharsets.UTF_8)).toList();
    }

    @Test
    void intruderPositionsCoverParameterAndBodyValues() {
        Endpoint ep = new Endpoint("POST", "/users/{id}/notes", "add", List.of(
                new Param("id", Param.Location.PATH, true, "42"),
                new Param("q", Param.Location.QUERY, false, "caf\u00e9 au lait"),
                new Param("X-Trace", Param.Location.HEADER, false, "t-1"),
                new Param("session", Param.Location.COOKIE, false, "abc")),
                List.of(new SecurityRequirement("k", SecurityRequirement.Kind.HEADER, "X-Api-Key", "<key>")),
                "{\"title\":\"h\u00e9llo\",\"count\":3,\"tags\":[\"a\",true],\"owner\":{\"id\":7}}",
                "application/json");
        RequestBuilder.BuiltRequest plain = new RequestBuilder().build(ep, "https://h/v1", Map.of("X-Custom", "c"));
        RequestBuilder.BuiltRequest built = new RequestBuilder().build(ep, "https://h/v1", Map.of("X-Custom", "c"),
                AuthValues.NONE, true);
        assertEquals(plain.raw, built.raw, "marking does not change the request");
        assertTrue(plain.positions.isEmpty());
        assertEquals(List.of("42", "caf%C3%A9%20au%20lait", "t-1", "abc", "h\u00e9llo", "3", "a", "true", "7"),
                marked(built), "auth placeholders and custom headers are not positions");
    }

    @Test
    void xmlAndFormBodyPositions() {
        Endpoint soap = new Endpoint("POST", "/svc", "op", List.of(), List.of(),
                "<e:Envelope xmlns:e=\"urn:e\"><e:Body><ns1:Get><ns1:id>string</ns1:id><ns1:n> 0 </ns1:n>"
                        + "<ns1:empty></ns1:empty></ns1:Get></e:Body></e:Envelope>", "text/xml");
        assertEquals(List.of("string", " 0 "),
                marked(new RequestBuilder().build(soap, "https://h", Map.of(), AuthValues.NONE, true)));
        Endpoint form = new Endpoint("POST", "/login", "login", List.of(), List.of(), "user=admin&pass=x&flag",
                "application/x-www-form-urlencoded");
        assertEquals(List.of("admin", "x"),
                marked(new RequestBuilder().build(form, "https://h", Map.of(), AuthValues.NONE, true)));
    }

    @Test
    void markerCharactersInUntrustedValuesAreHarmless() {
        Endpoint ep = new Endpoint("GET", "/a/{p}", "x", List.of(
                new Param("p", Param.Location.PATH, true, "x\uE001y\uE000"),
                new Param("h", Param.Location.HEADER, false, "\uE000\uE000v")), List.of(), "{\"k\":\"\uE001\"}",
                "application/json");
        RequestBuilder.BuiltRequest built = new RequestBuilder().build(ep, "https://h", Map.of(), AuthValues.NONE, true);
        assertFalse(built.raw.contains("\uE000") || built.raw.contains("\uE001"), built.raw);
        for (int[] r : built.positions) {
            assertTrue(r[0] < r[1] && r[1] <= built.raw.getBytes(java.nio.charset.StandardCharsets.UTF_8).length);
        }
    }

    @Test
    void literalMarkerCharactersInTheTemplateStayLiteral() {
        Endpoint ep = new Endpoint("GET", "/a\uE000b/{id}/c\uE001d", "x", List.of(
                new Param("id", Param.Location.PATH, true, "7")), List.of(
                new SecurityRequirement("k", SecurityRequirement.Kind.HEADER, "X-\uE000Key", "v\uE001")),
                null, null);
        RequestBuilder.BuiltRequest plain = new RequestBuilder().build(ep, "https://h", Map.of("X-C", "\uE000c"));
        RequestBuilder.BuiltRequest built = new RequestBuilder().build(ep, "https://h", Map.of("X-C", "\uE000c"),
                AuthValues.NONE, true);
        assertTrue(built.raw.startsWith("GET /a%EE%80%80b/7/c%EE%80%81d HTTP/1.1"), built.raw);
        assertEquals(plain.raw.substring(0, plain.raw.indexOf("\r\n")), built.raw.substring(0, built.raw.indexOf("\r\n")),
                "the request line is the same with or without positions");
        assertEquals(List.of("7"), marked(built), "only the value is a position");
    }

    @Test
    void multipartTextPartsArePositionsFilePartsAreNot() {
        String b = "----BSPBoundary";
        String body = "--" + b + "\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nadmin\r\n"
                + "--" + b + "\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nline1\r\nline2\r\n"
                + "--" + b + "\r\nContent-Disposition: form-data; name=\"empty\"\r\n\r\n\r\n"
                + "--" + b + "\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\nBYTES\r\n"
                + "--" + b + "--\r\n";
        Endpoint ep = new Endpoint("POST", "/upload", "u", List.of(), List.of(), body,
                "multipart/form-data; boundary=" + b);
        RequestBuilder.BuiltRequest built = new RequestBuilder().build(ep, "https://h", Map.of(), AuthValues.NONE, true);
        assertEquals(new RequestBuilder().build(ep, "https://h", Map.of()).raw, built.raw);
        assertEquals(List.of("admin", "line1\r\nline2"), marked(built));
    }
}
