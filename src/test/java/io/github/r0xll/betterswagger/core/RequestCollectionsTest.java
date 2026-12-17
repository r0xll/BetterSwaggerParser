package io.github.r0xll.betterswagger.core;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class RequestCollectionsTest {

    static DocumentRouter.Routed route(String text, String source) {
        return DocumentRouter.route(text.getBytes(StandardCharsets.UTF_8), source, Map.of());
    }

    static Endpoint find(ApiSpec spec, String method, String path) {
        return spec.endpoints().stream().filter(e -> e.method().equals(method) && e.path().equals(path))
                .findFirst().orElseThrow(() -> new AssertionError("missing " + method + " " + path
                        + " in " + spec.endpoints().stream().map(e -> e.method() + " " + e.path()).toList()));
    }

    static Param param(Endpoint e, String name) {
        return e.parameters().stream().filter(p -> p.name().equals(name)).findFirst().orElse(null);
    }

    static final String HAR = """
            {"log":{"version":"1.2","creator":{"name":"Firefox"},"entries":[
             {"_resourceType":"xhr","request":{"method":"GET",
               "url":"https://api.example.com/v1/users/42?expand=roles&q=a+b%2Bc",
               "headers":[{"name":"Authorization","value":"Bearer secret"},{"name":":authority","value":"x"},
                          {"name":"Accept","value":"application/json"},{"name":"X-Tenant","value":"t1"},
                          {"name":"Sec-Fetch-Mode","value":"cors"},{"name":"Cookie","value":"sid=1"}]}},
             {"_resourceType":"xhr","request":{"method":"GET","url":"https://api.example.com/v1/users/43?expand=roles"}},
             {"request":{"method":"POST","url":"https://api.example.com/v1/users",
               "headers":[{"name":"Content-Type","value":"application/json"}],
               "postData":{"mimeType":"application/json","text":"{\\"name\\":\\"a\\"}"}}},
             {"request":{"method":"POST","url":"https://api.example.com/login",
               "postData":{"mimeType":"","params":[{"name":"user","value":"a"},{"name":"pass","value":"b c"}]}}},
             {"_resourceType":"script","request":{"method":"GET","url":"https://api.example.com/app"}},
             {"request":{"method":"GET","url":"https://cdn.example.com/logo.png"}},
             {"request":{"method":"OPTIONS","url":"https://api.example.com/v1/users",
               "headers":[{"name":"Access-Control-Request-Method","value":"POST"}]}},
             {"request":{"method":"GET","url":"javascript:alert(1)"}},
             {"request":{"method":"GET","url":"https://other.example.net/health"}}
            ]}}""";

    @Test
    void harGroupsIdsDropsCredentialsAndNoise() {
        DocumentRouter.Routed r = route(HAR, null);
        ApiSpec spec = r.result().spec();
        assertEquals(ApiSpec.Version.HAR, spec.version());
        assertEquals("HAR capture (Firefox)", spec.title());
        assertEquals(4, spec.endpoints().size());
        Endpoint user = find(spec, "GET", "/v1/users/{id}");
        assertEquals("42", param(user, "id").exampleValue());
        assertEquals(Param.Location.PATH, param(user, "id").in());
        assertEquals("a b+c", param(user, "q").exampleValue(), "+ is a space in queries, %2B a plus");
        assertEquals("t1", param(user, "X-Tenant").exampleValue());
        assertNull(param(user, "Authorization"));
        assertNull(param(user, "Cookie"));
        assertNull(param(user, "Sec-Fetch-Mode"));
        assertNull(param(user, ":authority"));

        Endpoint create = find(spec, "POST", "/v1/users");
        assertEquals("{\"name\":\"a\"}", create.requestBody());
        assertEquals("application/json", create.requestContentType());
        Endpoint login = find(spec, "POST", "/login");
        assertEquals("user=a&pass=b+c", login.requestBody());
        assertEquals("application/x-www-form-urlencoded", login.requestContentType());

        assertEquals("https://api.example.com", spec.baseUrls().get(0), "most frequent origin first");
        assertTrue(spec.baseUrls().contains("https://other.example.net"));
        String warnings = String.join("\n", r.result().warnings());
        assertTrue(warnings.contains("Authorization"), warnings);
        assertTrue(warnings.contains("3 page load(s), static file(s) and CORS preflight(s)"), warnings);
        assertTrue(warnings.contains("1 repeated request"), warnings);
        assertTrue(warnings.contains("1 request(s) without an http(s) URL"), warnings);
    }

    @Test
    void repeatsMergeTheirQueryParameters() {
        String har = """
                {"log":{"version":"1.2","creator":{"name":"Burp"},"entries":[
                 {"request":{"method":"GET","url":"https://api.example.com/users?role=admin"}},
                 {"request":{"method":"GET","url":"https://api.example.com/users?limit=10&role=user"}},
                 {"request":{"method":"GET","url":"https://api.example.com/users/7?fields=email"}},
                 {"request":{"method":"GET","url":"https://api.example.com/users/9?debug=1"}}
                ]}}""";
        ApiSpec spec = route(har, null).result().spec();
        assertEquals(2, spec.endpoints().size());
        Endpoint list = find(spec, "GET", "/users");
        assertEquals("admin", param(list, "role").exampleValue(), "the first value seen is kept");
        assertEquals("10", param(list, "limit").exampleValue());
        assertEquals(1, list.parameters().stream().filter(p -> p.name().equals("role")).count());
        Endpoint one = find(spec, "GET", "/users/{id}");
        assertEquals("7", param(one, "id").exampleValue());
        assertEquals("email", param(one, "fields").exampleValue());
        assertEquals("1", param(one, "debug").exampleValue());
    }

    @Test
    void harRequestsBuild() {
        ApiSpec spec = route(HAR, null).result().spec();
        String raw = new RequestBuilder().build(find(spec, "GET", "/v1/users/{id}"),
                "https://api.example.com", Map.of()).raw;
        assertTrue(raw.startsWith("GET /v1/users/42?"), raw);
        assertFalse(raw.contains("secret"));
    }

    static final String INSOMNIA = """
            {"_type":"export","__export_format":4,"resources":[
             {"_id":"wrk_1","_type":"workspace","name":"Shop API"},
             {"_id":"env_base","_type":"environment","parentId":"wrk_1","name":"Base",
              "data":{"base_url":"https://shop.example.com","api":{"version":"v2"},"tenant":"base"}},
             {"_id":"env_dev","_type":"environment","parentId":"env_base","name":"Dev","data":{"tenant":"dev"}},
             {"_id":"fld_1","_type":"request_group","parentId":"wrk_1","name":"Orders"},
             {"_id":"req_1","_type":"request","parentId":"fld_1","name":"Get order","method":"GET",
              "url":"{{ _.base_url }}/{{ _.api.version }}/orders/{{ orderId }}",
              "parameters":[{"name":"tenant","value":"{{ _.tenant }}"},{"name":"debug","value":"1","disabled":true}],
              "headers":[{"name":"X-Trace","value":"on"},{"name":"X-Off","value":"1","disabled":true}],
              "authentication":{"type":"bearer","token":"t"}},
             {"_id":"req_2","_type":"request","parentId":"fld_1","name":"Search","method":"POST",
              "url":"{{ _.base_url }}/graphql",
              "body":{"mimeType":"application/graphql","text":"{\\"query\\":\\"{ orders { id } }\\",\\"variables\\":{}}"}},
             {"_id":"req_3","_type":"request","parentId":"wrk_1","name":"Upload","method":"POST",
              "url":"{{ _.base_url }}/files",
              "body":{"mimeType":"multipart/form-data","params":[{"name":"note","value":"hi"},
                      {"name":"file","type":"file","fileName":"/etc/passwd"}]}}
            ]}""";

    @Test
    void insomniaResolvesEnvironmentsFoldersAndBodies() {
        DocumentRouter.Routed r = route(INSOMNIA, null);
        ApiSpec spec = r.result().spec();
        assertEquals(ApiSpec.Version.INSOMNIA_4, spec.version());
        assertEquals("Shop API", spec.title());
        assertEquals("https://shop.example.com", spec.baseUrls().get(0));
        Endpoint get = find(spec, "GET", "/v2/orders/{orderId}");
        assertEquals("Orders / Get order", get.summary());
        assertEquals("dev", param(get, "tenant").exampleValue(), "sub-environment overrides the base");
        assertNull(param(get, "debug"));
        assertNotNull(param(get, "X-Trace"));
        assertNull(param(get, "X-Off"));
        assertEquals(Param.Location.PATH, param(get, "orderId").in());

        Endpoint gql = find(spec, "POST", "/graphql");
        assertEquals("application/json", gql.requestContentType());
        assertTrue(gql.requestBody().contains("\"query\""), gql.requestBody());

        Endpoint upload = find(spec, "POST", "/files");
        assertEquals("note=hi", upload.requestBody(), "file parts are never read");
        String warnings = String.join("\n", r.result().warnings());
        assertTrue(warnings.contains("Base, Dev"), warnings);
        assertTrue(warnings.toLowerCase().contains("auth"), warnings);
        assertTrue(warnings.contains("orderId"), warnings);
    }

    static final String BRUNO = """
            {"name":"Billing","version":"1","brunoConfig":{"version":"1"},
             "environments":[{"name":"local","variables":[{"name":"host","value":"http://localhost:8080","enabled":true},
                                                          {"name":"off","value":"x","enabled":false}]},
                             {"name":"prod","variables":[]}],
             "items":[
              {"type":"folder","name":"Invoices","items":[
                {"type":"http-request","name":"Get invoice","request":{"method":"GET",
                  "url":"{{host}}/invoices/:invoiceId?full=true",
                  "params":[{"name":"invoiceId","value":"","type":"path","enabled":true},
                            {"name":"full","value":"true","type":"query","enabled":true}],
                  "headers":[{"name":"X-Api","value":"1","enabled":true}],
                  "auth":{"mode":"bearer"},"script":{"req":"bru.setVar('a',1)"},"body":{"mode":"none"}}},
                {"type":"http-request","name":"Pay","request":{"method":"POST","url":"{{host}}/invoices/pay",
                  "body":{"mode":"formUrlEncoded","formUrlEncoded":[{"name":"amount","value":"10","enabled":true},
                                                                   {"name":"skip","value":"1","enabled":false}]}}}
              ]},
              {"type":"graphql-request","name":"Query","request":{"url":"{{host}}/gql",
                "body":{"mode":"graphql","graphql":{"query":"{ me { id } }","variables":"{\\"a\\":1}"}}}}
             ]}""";

    @Test
    void brunoUsesFirstEnvironmentFoldersAndBodyModes() {
        DocumentRouter.Routed r = route(BRUNO, null);
        ApiSpec spec = r.result().spec();
        assertEquals(ApiSpec.Version.BRUNO, spec.version());
        assertEquals("Billing", spec.title());
        assertEquals("http://localhost:8080", spec.baseUrls().get(0));
        Endpoint get = find(spec, "GET", "/invoices/{invoiceId}");
        assertEquals("Invoices / Get invoice", get.summary());
        assertEquals("true", param(get, "full").exampleValue());
        Endpoint pay = find(spec, "POST", "/invoices/pay");
        assertEquals("amount=10", pay.requestBody());
        Endpoint gql = find(spec, "POST", "/gql");
        assertEquals("{\"query\":\"{ me { id } }\",\"variables\":{\"a\":1}}", gql.requestBody());
        String warnings = String.join("\n", r.result().warnings());
        assertTrue(warnings.contains("\"local\" (the first of 2)"), warnings);
        assertTrue(warnings.contains("scripts"), warnings);
    }

    @Test
    void routerKeepsPostmanAndOpenApi() {
        String postman = """
                {"info":{"name":"P","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
                 "item":[{"name":"a","request":{"method":"GET","url":"https://p.example.com/a"}}]}""";
        DocumentRouter.Routed p = route(postman, null);
        assertEquals(DocumentRouter.Kind.POSTMAN_COLLECTION, p.kind());
        assertNotNull(p.root());
        String env = """
                {"name":"E","values":[{"key":"k","value":"v","enabled":true}],"_postman_variable_scope":"environment"}""";
        DocumentRouter.Routed e = route(env, null);
        assertEquals(DocumentRouter.Kind.POSTMAN_ENVIRONMENT, e.kind());
        assertNull(e.result());
        String openapi = """
                openapi: 3.0.0
                info: {title: T, version: '1'}
                paths:
                  /x: {get: {responses: {'200': {description: ok}}}}
                """;
        assertEquals(ApiSpec.Version.OPENAPI_3_0, route(openapi, null).result().spec().version());
    }

    @Test
    void routerRejectsEmptyAndOversized() {
        assertThrows(SpecException.class, () -> DocumentRouter.route(new byte[0], null, Map.of()));
        byte[] big = new byte[SpecLoader.MAX_INPUT_BYTES + 1];
        assertThrows(SpecException.class, () -> DocumentRouter.route(big, null, Map.of()));
        assertEquals('{', DocumentRouter.firstChar(new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, ' ', '{'}));
    }
}
