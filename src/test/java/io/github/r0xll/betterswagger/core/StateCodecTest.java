package io.github.r0xll.betterswagger.core;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class StateCodecTest {

    @Test
    void profilesRoundTrip() {
        AuthProfile oauth = new AuthProfile("svc", AuthProfile.Type.OAUTH2_CLIENT_CREDENTIALS, "", "", "", "",
                AuthProfile.KeyLocation.HEADER, "", "https://idp/token", "cid", "s3cr\"et", "read write", true,
                "eyJ.token", 1_900_000_000_000L);
        AuthProfile key = new AuthProfile("key", AuthProfile.Type.API_KEY, "", "", "", "api_key",
                AuthProfile.KeyLocation.QUERY, "k-1", "", "", "", "", false, "", 0);
        List<AuthProfile> profiles = List.of(oauth, key, AuthProfile.of("anon", AuthProfile.Type.NONE));
        assertEquals(profiles, StateCodec.profilesFromJson(StateCodec.profilesToJson(profiles)));
    }

    @Test
    void damagedOrForeignStateIsTolerated() {
        assertEquals(List.of(), StateCodec.profilesFromJson(null));
        assertEquals(List.of(), StateCodec.profilesFromJson("{not json"));
        assertEquals(List.of(), StateCodec.profilesFromJson("{\"a\":1}"));
        List<AuthProfile> odd = StateCodec.profilesFromJson(
                "[{\"name\":\"x\",\"type\":\"FUTURE_TYPE\",\"keyLocation\":7,\"extra\":{}}, 3]");
        assertEquals(1, odd.size());
        assertEquals(AuthProfile.Type.NONE, odd.get(0).type());
        assertEquals(AuthProfile.KeyLocation.HEADER, odd.get(0).keyLocation());
    }

    @Test
    void mapsRoundTrip() {
        Map<String, String> env = new LinkedHashMap<>();
        env.put("baseUrl", "https://api");
        env.put("token", "a\nb");
        assertEquals(env, StateCodec.mapFromJson(StateCodec.mapToJson(env)));
        assertEquals(Map.of("n", "1"), StateCodec.mapFromJson("{\"n\":1,\"o\":{\"x\":1}}"));
    }
}
