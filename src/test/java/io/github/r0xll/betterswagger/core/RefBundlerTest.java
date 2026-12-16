package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class RefBundlerTest {

    static final String SOURCE = "https://api.example.com/specs/v1/openapi.yaml";

    static final String ROOT = """
            openapi: 3.0.3
            info: {title: Split, version: '1'}
            paths:
              /pets/{id}:
                get:
                  parameters:
                    - $ref: 'common/params.yaml#/Id'
                  responses:
                    '200':
                      description: ok
                      content:
                        application/json:
                          schema: {$ref: './models/pet.yaml'}
                    '500': {$ref: 'https://evil.example.net/errors.yaml#/E'}
              /owners:
                post:
                  requestBody:
                    content:
                      application/json:
                        schema: {$ref: '../shared/owner.json#/Owner'}
                  responses: {'201': {description: created}}
            """;

    /** Records every URL asked for; serves from a map. */
    static final class FakeHost implements RefBundler.Fetcher {
        final Map<String, String> docs = new HashMap<>();
        final List<String> asked = new ArrayList<>();

        @Override
        public byte[] fetch(String url) {
            asked.add(url);
            String d = docs.get(url);
            return d == null ? null : d.getBytes(StandardCharsets.UTF_8);
        }
    }

    static FakeHost host() {
        FakeHost h = new FakeHost();
        h.docs.put("https://api.example.com/specs/v1/common/params.yaml", """
                Id: {name: id, in: path, required: true, schema: {$ref: '#/IdType'}}
                IdType: {type: integer, minimum: 1}
                """);
        h.docs.put("https://api.example.com/specs/v1/models/pet.yaml", """
                type: object
                properties:
                  name: {type: string}
                  owner: {$ref: '../../shared/owner.json#/Owner'}
                  self: {$ref: '#'}
                """);
        h.docs.put("https://api.example.com/specs/shared/owner.json", """
                {"Owner":{"type":"object","required":["email"],"properties":{"email":{"type":"string"},
                 "pet":{"$ref":"../v1/models/pet.yaml"}}}}""");
        return h;
    }

    static JsonNode load(String yaml) {
        return new SpecLoader().load(yaml.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void bundlesSameOriginDocumentsOnceAndRewritesPointers() {
        FakeHost h = host();
        RefBundler.Result r = RefBundler.bundle(load(ROOT), SOURCE, h);
        assertEquals(3, r.fetched());
        assertEquals(3, h.asked.size(), "each document fetched once, cycles included: " + h.asked);
        assertTrue(h.asked.stream().allMatch(u -> u.startsWith("https://api.example.com/")), h.asked.toString());

        JsonNode root = r.root();
        String param = root.at("/paths/~1pets~1{id}/get/parameters/0/$ref").asText();
        assertTrue(param.matches("#/x-bundled/\\d/Id"), param);
        String bundledIdType = root.at(param.substring(1) + "/schema/$ref").asText();
        assertTrue(bundledIdType.matches("#/x-bundled/\\d/IdType"), "internal refs of a fetched doc are re-based");
        assertEquals("https://evil.example.net/errors.yaml#/E", root.at("/paths/~1pets~1{id}/get/responses/500/$ref").asText(), "other origins are left alone");

        String warnings = String.join("\n", r.warnings());
        assertTrue(warnings.contains("Bundled 3 external document(s)"), warnings);
        assertTrue(warnings.contains("evil.example.net"), warnings);
    }

    @Test
    void bundledDocumentParsesThroughTheRouter() {
        FakeHost h = host();
        DocumentRouter.Routed routed = DocumentRouter.route(ROOT.getBytes(StandardCharsets.UTF_8), SOURCE, Map.of(), h);
        ApiSpec spec = routed.result().spec();
        Endpoint pet = spec.endpoints().stream().filter(e -> e.path().equals("/pets/{id}")).findFirst().orElseThrow();
        assertEquals("id", pet.parameters().get(0).name());
        Endpoint owners = spec.endpoints().stream().filter(e -> e.path().equals("/owners")).findFirst().orElseThrow();
        assertTrue(owners.requestBody().contains("email"), owners.requestBody());

        // The saved document is the bundled one: it parses again with no network.
        DocumentRouter.Routed offline = DocumentRouter.route(routed.document(), SOURCE, Map.of(), null);
        Endpoint again = offline.result().spec().endpoints().stream().filter(e -> e.path().equals("/owners"))
                .findFirst().orElseThrow();
        assertEquals(owners.requestBody(), again.requestBody());
    }

    @Test
    void offByDefaultAndNoFetchForLocalFiles() {
        FakeHost h = host();
        DocumentRouter.Routed routed = DocumentRouter.route(ROOT.getBytes(StandardCharsets.UTF_8), SOURCE, Map.of());
        assertTrue(String.join("\n", routed.result().warnings()).contains("External or non-local $ref not followed"));
        RefBundler.Result local = RefBundler.bundle(load(ROOT), null, h);
        assertEquals(0, local.fetched());
        assertTrue(h.asked.isEmpty());
    }

    @Test
    void portAndSchemeAreOrigin() throws Exception {
        java.net.URI a = new java.net.URI("https://api.example.com/x");
        assertTrue(RefBundler.sameOrigin(a, new java.net.URI("https://API.example.com:443/y")));
        assertFalse(RefBundler.sameOrigin(a, new java.net.URI("http://api.example.com/y")));
        assertFalse(RefBundler.sameOrigin(a, new java.net.URI("https://api.example.com:8443/y")));
        assertFalse(RefBundler.sameOrigin(a, new java.net.URI("https://user@api.example.com/y")));
        assertFalse(RefBundler.sameOrigin(a, new java.net.URI("file:///etc/passwd")));
    }

    @Test
    void failuresAndSuppliedBundleSectionAreHandled() {
        FakeHost h = new FakeHost(); // serves nothing
        String doc = """
                openapi: 3.0.3
                info: {title: T, version: '1'}
                x-bundled: {'0': {Evil: {type: string}}}
                paths:
                  /a:
                    get:
                      parameters: [{$ref: 'missing.yaml#/P'}, {$ref: 'missing.yaml#/Q'}, {$ref: '/abs.yaml#anchor'}]
                      responses: {'200': {description: ok}}
                """;
        RefBundler.Result r = RefBundler.bundle(load(doc), SOURCE, h);
        assertEquals(0, r.fetched());
        assertEquals(1, h.asked.size(), "a failed document is not asked for again");
        assertFalse(r.root().has("x-bundled"), "a section the document supplied is dropped");
        assertTrue(String.join("\n", r.warnings()).contains("could not be fetched"), r.warnings().toString());
    }

    @Test
    void documentCountIsCapped() {
        RefBundler.Fetcher endless = url -> {
            int n = Integer.parseInt(url.replaceAll(".*/d(\\d+)\\.json$", "$1"));
            return ("{\"next\":{\"$ref\":\"d" + (n + 1) + ".json\"}}").getBytes(StandardCharsets.UTF_8);
        };
        String doc = "{\"openapi\":\"3.0.3\",\"info\":{\"title\":\"T\",\"version\":\"1\"},\"paths\":{},"
                + "\"x-start\":{\"$ref\":\"d0.json\"}}";
        RefBundler.Result r = RefBundler.bundle(load(doc), SOURCE, endless);
        assertEquals(RefBundler.MAX_DOCUMENTS, r.fetched());
        assertTrue(String.join("\n", r.warnings()).contains("Only the first"), r.warnings().toString());
    }
}
