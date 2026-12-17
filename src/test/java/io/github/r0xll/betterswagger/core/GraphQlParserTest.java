package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import static io.github.r0xll.betterswagger.core.RequestCollectionsTest.route;
import static org.junit.jupiter.api.Assertions.*;

class GraphQlParserTest {

    static final String SCHEMA = """
            {"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},
             "subscriptionType":{"name":"Subscription"},
             "types":[
              {"kind":"OBJECT","name":"Query","fields":[
                {"name":"user","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,
                    "ofType":{"kind":"SCALAR","name":"ID","ofType":null}}}],
                 "type":{"kind":"OBJECT","name":"User","ofType":null}},
                {"name":"users","args":[{"name":"first","type":{"kind":"SCALAR","name":"Int","ofType":null}}],
                 "type":{"kind":"LIST","name":null,"ofType":{"kind":"OBJECT","name":"User","ofType":null}}},
                {"name":"version","args":[],"type":{"kind":"SCALAR","name":"String","ofType":null}},
                {"name":"bad name","args":[],"type":{"kind":"SCALAR","name":"String","ofType":null}}]},
              {"kind":"OBJECT","name":"Mutation","fields":[
                {"name":"updateUser","args":[{"name":"input","type":{"kind":"NON_NULL","name":null,
                    "ofType":{"kind":"INPUT_OBJECT","name":"UserInput","ofType":null}}}],
                 "type":{"kind":"OBJECT","name":"User","ofType":null}}]},
              {"kind":"OBJECT","name":"User","fields":[
                {"name":"id","args":[],"type":{"kind":"NON_NULL","ofType":{"kind":"SCALAR","name":"ID"}}},
                {"name":"email","args":[],"type":{"kind":"SCALAR","name":"String"}},
                {"name":"role","args":[],"type":{"kind":"ENUM","name":"Role"}},
                {"name":"friends","args":[],"type":{"kind":"LIST","ofType":{"kind":"OBJECT","name":"User"}}}]},
              {"kind":"INPUT_OBJECT","name":"UserInput","inputFields":[
                {"name":"email","type":{"kind":"SCALAR","name":"String"}},
                {"name":"role","type":{"kind":"ENUM","name":"Role"}},
                {"name":"tags","type":{"kind":"LIST","ofType":{"kind":"SCALAR","name":"String"}}}]},
              {"kind":"ENUM","name":"Role","enumValues":[{"name":"USER"},{"name":"ADMIN"}]},
              {"kind":"OBJECT","name":"Subscription","fields":[]}
             ]}}}""";

    static Endpoint op(ApiSpec spec, String name) {
        return spec.endpoints().stream().filter(e -> e.summary().contains(name)).findFirst()
                .orElseThrow(() -> new AssertionError(name + " in " + spec.endpoints().stream()
                        .map(Endpoint::summary).toList()));
    }

    static JsonNode body(Endpoint e) throws Exception {
        return new ObjectMapper().readTree(e.requestBody());
    }

    @Test
    void onePostPerQueryAndMutation() throws Exception {
        ParseResult r = route(SCHEMA, "https://api.example.com/api/graphql").result();
        ApiSpec spec = r.spec();
        assertEquals(ApiSpec.Version.GRAPHQL, spec.version());
        assertEquals(4, spec.endpoints().size(), "user, users, version, updateUser; 'bad name' skipped");
        assertEquals("https://api.example.com", spec.baseUrls().get(0));
        spec.endpoints().forEach(e -> {
            assertEquals("POST", e.method());
            assertEquals("/api/graphql", e.path(), "endpoint path from the introspection URL");
            assertEquals("application/json", e.requestContentType());
        });

        JsonNode user = body(op(spec, "user"));
        String q = user.path("query").asText();
        assertTrue(q.startsWith("query User($id: ID!) { user(id: $id) {"), q);
        assertTrue(q.contains("email") && q.contains("role"), q);
        assertEquals("User", user.path("operationName").asText());
        assertTrue(user.path("variables").has("id"));

        JsonNode update = body(op(spec, "updateUser"));
        assertTrue(update.path("query").asText().startsWith("mutation UpdateUser($input: UserInput!)"));
        JsonNode input = update.path("variables").path("input");
        assertTrue(input.isObject(), update.toString());
        assertEquals("USER", input.path("role").asText(), "enum example is its first value");
        assertTrue(input.path("tags").isArray());

        JsonNode version = body(op(spec, "version"));
        assertEquals("query Version { version }", version.path("query").asText());

        String warnings = String.join("\n", r.warnings());
        assertTrue(warnings.contains("Subscriptions"), warnings);
        assertTrue(warnings.contains("1 field(s)"), warnings);
        assertTrue(warnings.contains("CWE-200"), warnings);
    }

    @Test
    void bareSchemaAndDefaultPath() {
        String bare = SCHEMA.substring(SCHEMA.indexOf("{\"__schema\""), SCHEMA.length() - 1);
        ParseResult r = route(bare, null).result();
        assertEquals("/graphql", r.spec().endpoints().get(0).path());
        assertTrue(r.spec().baseUrls().isEmpty());
        assertTrue(String.join("\n", r.warnings()).contains("/graphql"));
    }

    @Test
    void recursiveTypesAreBounded() throws Exception {
        String q = body(op(route(SCHEMA, null).result().spec(), "users")).path("query").asText();
        assertTrue(q.length() < 400, q);
    }
}
