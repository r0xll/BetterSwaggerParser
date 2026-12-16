package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON for the state kept in the Burp project file: auth profiles and string maps
 * (the Postman environment). Reading goes through the hardened {@link SpecLoader}
 * and tolerates missing or unknown fields, since a project file may come from
 * another version of the extension (or another person).
 */
public final class StateCodec {

    static final int MAX_PROFILES = 100;
    static final int MAX_ENTRIES = 10_000;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private StateCodec() { }

    public static String profilesToJson(List<AuthProfile> profiles) {
        ArrayNode array = MAPPER.createArrayNode();
        for (AuthProfile p : profiles) {
            ObjectNode o = array.addObject();
            o.put("name", p.name());
            o.put("type", p.type().name());
            o.put("token", p.token());
            o.put("username", p.username());
            o.put("password", p.password());
            o.put("keyName", p.keyName());
            o.put("keyLocation", p.keyLocation().name());
            o.put("keyValue", p.keyValue());
            o.put("tokenUrl", p.tokenUrl());
            o.put("clientId", p.clientId());
            o.put("clientSecret", p.clientSecret());
            o.put("scope", p.scope());
            o.put("clientAuthInHeader", p.clientAuthInHeader());
            o.put("accessToken", p.accessToken());
            o.put("expiresAtMillis", p.expiresAtMillis());
            o.put("refreshToken", p.refreshToken());
            o.put("authorizeUrl", p.authorizeUrl());
            o.put("redirectUri", p.redirectUri());
        }
        return write(array);
    }

    public static List<AuthProfile> profilesFromJson(String json) {
        List<AuthProfile> out = new ArrayList<>();
        JsonNode root = read(json);
        if (root == null || !root.isArray()) {
            return out;
        }
        for (JsonNode o : root) {
            if (out.size() >= MAX_PROFILES) {
                break;
            }
            if (!o.isObject()) {
                continue;
            }
            out.add(new AuthProfile(text(o, "name"), enumValue(AuthProfile.Type.class, text(o, "type")),
                    text(o, "token"), text(o, "username"), text(o, "password"), text(o, "keyName"),
                    enumValue(AuthProfile.KeyLocation.class, text(o, "keyLocation")), text(o, "keyValue"),
                    text(o, "tokenUrl"), text(o, "clientId"), text(o, "clientSecret"), text(o, "scope"),
                    o.path("clientAuthInHeader").asBoolean(false), text(o, "accessToken"),
                    o.path("expiresAtMillis").asLong(0), text(o, "refreshToken"), text(o, "authorizeUrl"),
                    text(o, "redirectUri")));
        }
        return out;
    }

    public static String mapToJson(Map<String, String> map) {
        ObjectNode o = MAPPER.createObjectNode();
        map.forEach(o::put);
        return write(o);
    }

    public static Map<String, String> mapFromJson(String json) {
        Map<String, String> out = new LinkedHashMap<>();
        JsonNode root = read(json);
        if (root == null || !root.isObject()) {
            return out;
        }
        Iterator<Map.Entry<String, JsonNode>> fields = root.fields();
        while (fields.hasNext() && out.size() < MAX_ENTRIES) {
            Map.Entry<String, JsonNode> e = fields.next();
            if (e.getValue().isValueNode()) {
                out.put(e.getKey(), e.getValue().asText());
            }
        }
        return out;
    }

    private static JsonNode read(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return new SpecLoader().load(json);
        } catch (SpecException e) {
            return null; // damaged state: start empty rather than fail to load
        }
    }

    private static String write(JsonNode node) {
        try {
            return MAPPER.writeValueAsString(node);
        } catch (JsonProcessingException e) {
            throw new SpecException("Could not serialize state: " + e.getMessage(), e);
        }
    }

    private static String text(JsonNode o, String field) {
        JsonNode v = o.get(field);
        return v != null && v.isValueNode() ? v.asText() : "";
    }

    private static <E extends Enum<E>> E enumValue(Class<E> type, String name) {
        try {
            return Enum.valueOf(type, name);
        } catch (IllegalArgumentException e) {
            return null; // AuthProfile falls back to a default
        }
    }
}
