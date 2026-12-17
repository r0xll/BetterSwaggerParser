package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Schema snapshots, negative tests, mass assignment and response checks. */
class SchemaChecksTest {

    private static final String SPEC = """
            openapi: 3.0.3
            info: {title: t, version: '1'}
            servers: [{url: 'https://api.example.com/v2'}]
            paths:
              /users:
                post:
                  parameters:
                    - {name: limit, in: query, required: true, schema: {type: integer, minimum: 1, maximum: 100}}
                    - {name: sort, in: query, schema: {type: string, enum: [asc, desc]}}
                  requestBody:
                    content:
                      application/json:
                        schema: {$ref: '#/components/schemas/UserInput'}
                  responses:
                    '201':
                      description: created
                      content:
                        application/json:
                          schema: {$ref: '#/components/schemas/User'}
              /users/{id}:
                get:
                  parameters:
                    - {name: id, in: path, required: true, schema: {type: string, format: uuid}}
                  responses:
                    '200':
                      description: ok
                      content:
                        application/json:
                          schema: {$ref: '#/components/schemas/User'}
                    default:
                      description: error
                      content:
                        application/json:
                          schema: {type: object, properties: {message: {type: string}}}
              /users/me:
                get:
                  responses:
                    '200': {description: ok}
            components:
              schemas:
                UserInput:
                  type: object
                  required: [email, age]
                  properties:
                    email: {type: string, format: email, maxLength: 64}
                    age: {type: integer, minimum: 13, exclusiveMaximum: true, maximum: 130}
                    nickname: {type: string, minLength: 3, pattern: '^(a+)+$'}
                    password: {type: string, writeOnly: true}
                    id: {type: string, readOnly: true}
                    address:
                      type: object
                      properties:
                        zip: {type: string, maxLength: 10}
                User:
                  allOf:
                    - $ref: '#/components/schemas/UserInput'
                    - type: object
                      required: [id]
                      properties:
                        role: {type: string, enum: [user, support, admin]}
                        balance: {type: number}
                        manager: {$ref: '#/components/schemas/User'}
            """;

    private static List<Endpoint> endpoints() {
        JsonNode root = new SpecLoader().load(SPEC);
        return new SpecParser().parse(root, "https://api.example.com/openapi.yaml").spec().endpoints();
    }

    private static Endpoint find(List<Endpoint> eps, String method, String path) {
        return eps.stream().filter(e -> e.method().equals(method) && e.path().equals(path)).findFirst().orElseThrow();
    }

    @Test
    void snapshotKeepsConstraintsButNotPatterns() {
        Endpoint post = find(endpoints(), "POST", "/users");
        ObjectNode req = post.requestSchema();
        assertEquals("object", req.get("type").asText());
        assertEquals(13, req.at("/properties/age/minimum").asInt());
        assertEquals(130, req.at("/properties/age/exclusiveMaximum").asInt(), "3.0 boolean form becomes a bound");
        assertEquals(64, req.at("/properties/email/maxLength").asInt());
        assertTrue(req.at("/properties/password/writeOnly").asBoolean());
        assertTrue(req.at("/properties/id/readOnly").asBoolean());
        assertFalse(req.toString().contains("pattern"), "attacker regexes are never kept");
        assertEquals(List.of("email", "age"), List.of(req.get("required").get(0).asText(), req.get("required").get(1).asText()));

        ObjectNode user = post.responseSchemas().get("201");
        assertNotNull(user, "allOf merged into one object");
        assertTrue(user.at("/properties/email").isObject());
        assertTrue(user.at("/properties/role/enum").isArray());
        assertTrue(user.at("/properties/manager").isObject(), "the cyclic $ref is cut, not followed forever");

        Param limit = post.parameters().stream().filter(p -> p.name().equals("limit")).findFirst().orElseThrow();
        assertEquals(100, limit.constraints().get("maximum").asInt());
        assertFalse(limit.schema().has("maximum"), "the exported schema stays minimal");
    }

    @Test
    void snapshotOfAHugeSchemaIsBounded() {
        StringBuilder sb = new StringBuilder("{\"components\":{\"schemas\":{");
        for (int i = 0; i < 50; i++) {
            sb.append(i == 0 ? "" : ",").append("\"S").append(i).append("\":{\"type\":\"object\",\"properties\":{");
            for (int j = 0; j < 50; j++) {
                sb.append(j == 0 ? "" : ",").append("\"p").append(j).append("\":{\"$ref\":\"#/components/schemas/S")
                        .append((i + 1) % 50).append("\"}");
            }
            sb.append("}}");
        }
        sb.append("}}}");
        JsonNode root = new SpecLoader().load(sb.toString());
        RefResolver refs = new RefResolver(root, w -> { });
        ObjectNode snap = SchemaSnapshot.of(root.at("/components/schemas/S0"), refs);
        assertNotNull(snap);
        assertTrue(snap.toString().length() < 2_000_000, "bounded by the node budget");
        assertTrue(snap.toString().contains(SchemaSnapshot.OPEN), "truncated parts are marked open");
    }

    @Test
    void negativeTestsBreakEachConstraint() {
        Endpoint post = find(endpoints(), "POST", "/users");
        List<NegativeTests.Mutant> mutants = NegativeTests.generate(post, 200);
        List<String> labels = mutants.stream().map(NegativeTests.Mutant::label).toList();
        assertTrue(labels.contains("limit: below minimum 1"), labels.toString());
        assertTrue(labels.contains("limit: above maximum 100"), labels.toString());
        assertTrue(labels.contains("limit: required, left out"), labels.toString());
        assertTrue(labels.contains("sort: not in enum"), labels.toString());
        assertTrue(labels.contains("age: below minimum 13"), labels.toString());
        assertTrue(labels.contains("age: at exclusiveMaximum 130"), labels.toString());
        assertTrue(labels.contains("email: invalid email"), labels.toString());
        assertTrue(labels.contains("email: above maxLength 64"), labels.toString());
        assertTrue(labels.contains("nickname: below minLength 3"), labels.toString());
        assertTrue(labels.contains("age: required, left out"), labels.toString());
        assertTrue(labels.contains("address.zip: above maxLength 10"), labels.toString());
        assertTrue(labels.contains("age: null"), labels.toString());
        assertTrue(labels.stream().noneMatch(l -> l.startsWith("id:")), "readOnly fields are not request fields");

        NegativeTests.Mutant below = mutants.get(labels.indexOf("age: below minimum 13"));
        assertTrue(below.endpoint().requestBody().contains("\"age\":12"), below.endpoint().requestBody());
        NegativeTests.Mutant limit = mutants.get(labels.indexOf("limit: below minimum 1"));
        assertEquals("0", limit.endpoint().parameters().stream().filter(p -> p.name().equals("limit"))
                .findFirst().orElseThrow().exampleValue());
        NegativeTests.Mutant missing = mutants.get(labels.indexOf("age: required, left out"));
        assertFalse(missing.endpoint().requestBody().contains("\"age\""));

        assertEquals(5, NegativeTests.generate(post, 5).size(), "capped per endpoint");
        Endpoint undocumented = new Endpoint("GET", "/x", "", List.of(new Param("q", Param.Location.QUERY, true, "1")),
                List.of(), null, null);
        assertEquals(List.of("q: required, left out"),
                NegativeTests.generate(undocumented, 40).stream().map(NegativeTests.Mutant::label).toList(),
                "no constraints, nothing to break but presence");
    }

    @Test
    void massAssignmentAddsReadOnlyAndResponseOnlyFields() {
        List<Endpoint> eps = endpoints();
        Endpoint post = find(eps, "POST", "/users");
        MassAssignment.Probe probe = MassAssignment.build(post, eps, false);
        assertNotNull(probe);
        assertEquals("readOnly", probe.origin().get("id"));
        assertEquals("response only", probe.origin().get("role"));
        assertEquals("admin", probe.values().get("role").asText(), "the privileged enum value is chosen");
        assertEquals(999999, probe.values().get("balance").asInt());
        assertFalse(probe.values().containsKey("manager"), "nested objects are left alone");
        assertTrue(probe.endpoint().requestBody().contains("\"role\":\"admin\""));

        MassAssignment.Probe guessed = MassAssignment.build(post, eps, true);
        assertEquals("guessed", guessed.origin().get("isAdmin"));
        assertTrue(guessed.values().get("isAdmin").asBoolean());

        byte[] echo = "{\"data\":{\"id\":\"x\",\"role\":\"ADMIN\",\"balance\":999999.0}}".getBytes(StandardCharsets.UTF_8);
        assertEquals(List.of("role=admin", "balance=999999"), MassAssignment.reflected(probe, echo));
        assertNull(MassAssignment.build(find(eps, "GET", "/users/{id}"), eps, true), "GET has no body");
    }

    @Test
    void responseValidatorFlagsExposure() throws Exception {
        Endpoint get = find(endpoints(), "GET", "/users/{id}");
        byte[] body = ("{\"id\":\"1\",\"email\":\"a@b.c\",\"age\":\"old\",\"role\":\"root\",\"password\":\"x\","
                + "\"passwordHash\":\"$2b$...\",\"nextPageToken\":\"abc\",\"internalNotes\":\"n\","
                + "\"manager\":{\"id\":\"2\",\"email\":\"m@b.c\",\"age\":40,\"ssn\":\"123\"}}")
                .getBytes(StandardCharsets.UTF_8);
        ResponseValidator.Report r = ResponseValidator.check(get, 200, body);
        assertTrue(r.exposure());
        assertEquals(1, r.count(ResponseValidator.Kind.WRITE_ONLY_RETURNED));
        assertEquals(1, r.count(ResponseValidator.Kind.TYPE), "age is a string");
        assertEquals(1, r.count(ResponseValidator.Kind.ENUM), "role root");
        List<String> undocumented = r.issues().stream().filter(i -> i.kind() == ResponseValidator.Kind.UNDOCUMENTED)
                .map(i -> i.path() + (i.sensitive() ? "!" : "")).toList();
        assertTrue(undocumented.contains("$.passwordHash!"), undocumented.toString());
        assertTrue(undocumented.contains("$.nextPageToken"), "pagination tokens are not secrets");
        assertTrue(undocumented.contains("$.internalNotes"));
        assertTrue(r.summary().startsWith("schema: 1 write-only property returned (password)"), r.summary());

        assertEquals(ResponseValidator.Report.NONE, ResponseValidator.check(get, 200, "not json".getBytes()));
        assertTrue(ResponseValidator.check(get, 404, "{\"message\":\"x\"}".getBytes()).isEmpty(), "default schema");
        assertEquals(1, ResponseValidator.check(get, 500, "{\"message\":\"x\",\"stack\":\"at ...\"}".getBytes())
                .count(ResponseValidator.Kind.UNDOCUMENTED));

        ObjectNode list = (ObjectNode) new ObjectMapper().readTree(
                "{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\"}}}}");
        StringBuilder big = new StringBuilder("[");
        for (int i = 0; i < 500; i++) {
            big.append(i == 0 ? "" : ",").append("{\"a\":\"x\",\"secret\":\"y\"}");
        }
        ResponseValidator.Report many = ResponseValidator.validate(new ObjectMapper().readTree(big + "]"), list);
        assertEquals(1, many.issues().size(), "one finding per key, not per array item");
    }

    @Test
    void sensitiveNames() {
        for (String s : List.of("password", "apiKey", "api_key", "secretKey", "passwordHash", "ssn", "cardNumber",
                "refresh_token", "mfaSeed", "dateOfBirth")) {
            assertTrue(ResponseValidator.sensitive(s), s);
        }
        for (String s : List.of("shipping", "nextPageToken", "username", "description", "spinner", "csrfToken")) {
            assertFalse(ResponseValidator.sensitive(s), s);
        }
    }

    @Test
    void matcherPrefersLiteralPaths() {
        List<Endpoint> eps = endpoints();
        EndpointMatcher m = EndpointMatcher.forBaseUrl(eps, "https://api.example.com/v2/");
        assertEquals("/users/me", m.match("GET", "/v2/users/me?x=1").path());
        assertEquals("/users/{id}", m.match("get", "/v2/users/42").path());
        assertNull(m.match("GET", "/v1/users/42"));
        assertNull(m.match("DELETE", "/v2/users/42"));
        assertEquals("/users", m.match("POST", "/v2/users/").path());
    }

    @Test
    void closedObjectsWithoutPropertiesFlagEveryKey() throws Exception {
        JsonNode root = new SpecLoader().load("""
                {"components":{"schemas":{"Empty":{"type":"object","additionalProperties":false}}}}""");
        ObjectNode snap = SchemaSnapshot.of(root.at("/components/schemas/Empty"), new RefResolver(root, w -> { }));
        ResponseValidator.Report r = ResponseValidator.validate(new ObjectMapper().readTree("{\"apiKey\":\"k\"}"), snap);
        assertEquals(1, r.count(ResponseValidator.Kind.UNDOCUMENTED), r.toString());
        assertTrue(r.exposure());
        ObjectNode open = (ObjectNode) new ObjectMapper().readTree("{\"type\":\"object\"}");
        assertTrue(ResponseValidator.validate(new ObjectMapper().readTree("{\"x\":1}"), open).isEmpty(),
                "an object with no properties and no additionalProperties documents nothing");
    }

    @Test
    void allOfMembersRefineTheSameProperty() {
        JsonNode root = new SpecLoader().load("""
                {"components":{"schemas":{"S":{"allOf":[
                  {"type":"object","properties":{"role":{"type":"string"},"tags":{"type":"array","items":{"type":"string"}}}},
                  {"properties":{"role":{"readOnly":true,"enum":["user","admin"]},
                                 "tags":{"items":{"maxLength":8}}}}]}}}}""");
        ObjectNode snap = SchemaSnapshot.of(root.at("/components/schemas/S"), new RefResolver(root, w -> { }));
        JsonNode role = snap.at("/properties/role");
        assertEquals("string", role.path("type").asText());
        assertTrue(role.path("readOnly").asBoolean(), snap.toString());
        assertEquals(2, role.path("enum").size());
        assertEquals("string", snap.at("/properties/tags/items/type").asText());
        assertEquals(8, snap.at("/properties/tags/items/maxLength").asInt(), snap.toString());
    }

    @Test
    void laterArrayItemsAreChecked() throws Exception {
        ObjectNode list = (ObjectNode) new ObjectMapper().readTree(
                "{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\"}}}}");
        StringBuilder body = new StringBuilder("[");
        for (int i = 0; i < 300; i++) {
            body.append(i == 0 ? "" : ",").append(i == 250 ? "{\"a\":\"x\",\"password\":\"p\"}" : "{\"a\":\"x\"}");
        }
        ResponseValidator.Report r = ResponseValidator.validate(new ObjectMapper().readTree(body + "]"), list);
        assertEquals(List.of("$[250].password"), r.issues().stream().map(ResponseValidator.Issue::path).toList());
        assertFalse(r.truncated());

        StringBuilder huge = new StringBuilder("[");
        for (int i = 0; i < ResponseValidator.MAX_VISITS + 10; i++) {
            huge.append(i == 0 ? "" : ",").append("{\"a\":\"x\"}");
        }
        assertTrue(ResponseValidator.validate(new ObjectMapper().readTree(huge + "]"), list).truncated(),
                "running out of budget is reported, not silent");
    }

    @Test
    void endpointCopiesKeepSchemas() {
        Endpoint post = find(endpoints(), "POST", "/users");
        Endpoint copy = post.withParamValues(Map.of("limit", "5")).withRequestBody("{}", "application/json")
                .withDeprecated(true);
        assertEquals(post.requestSchema(), copy.requestSchema());
        assertEquals(post.responseSchemas(), copy.responseSchemas());
    }
}
