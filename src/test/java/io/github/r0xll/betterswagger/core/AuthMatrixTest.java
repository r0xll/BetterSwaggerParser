package io.github.r0xll.betterswagger.core;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static io.github.r0xll.betterswagger.core.AuthMatrix.Verdict.*;
import static org.junit.jupiter.api.Assertions.*;

class AuthMatrixTest {

    private static AuthMatrix.Observation obs(int status, int length) {
        return new AuthMatrix.Observation(status, length);
    }

    @Test
    void deniedIsEnforced() {
        assertEquals(ENFORCED, AuthMatrix.judge(obs(200, 900), obs(403, 30), false));
        assertEquals(ENFORCED, AuthMatrix.judge(obs(200, 900), obs(401, 0), true));
    }

    @Test
    void similarSuccessIsABypass() {
        assertEquals(SAME_AS_BASELINE, AuthMatrix.judge(obs(200, 1000), obs(200, 1020), false));
        assertEquals(NO_AUTH_NEEDED, AuthMatrix.judge(obs(200, 1000), obs(200, 1000), true));
        assertEquals(SAME_AS_BASELINE, AuthMatrix.judge(obs(200, 100_000), obs(200, 104_000), false), "within 5%");
    }

    @Test
    void differentSuccessNeedsReview() {
        assertEquals(DIFFERS, AuthMatrix.judge(obs(200, 1000), obs(200, 200), false));
        assertEquals(DIFFERS, AuthMatrix.judge(obs(404, 50), obs(200, 50), false), "baseline failed, other succeeded");
        assertEquals(NO_AUTH_NEEDED, AuthMatrix.judge(null, obs(204, 0), true), "a 2xx without credentials is enough");
    }

    @Test
    void otherOutcomes() {
        assertEquals(INCONCLUSIVE, AuthMatrix.judge(obs(200, 10), obs(404, 10), false));
        assertEquals(INCONCLUSIVE, AuthMatrix.judge(obs(200, 10), obs(302, 0), true));
        assertEquals(ERROR, AuthMatrix.judge(obs(200, 10), AuthMatrix.Observation.NO_RESPONSE, false));
        assertEquals(ERROR, AuthMatrix.judge(obs(200, 10), null, false));
    }

    @Test
    void worstOfARow() {
        assertEquals(NO_AUTH_NEEDED, AuthMatrix.worst(List.of(ENFORCED, DIFFERS, NO_AUTH_NEEDED)));
        assertEquals(ENFORCED, AuthMatrix.worst(List.of(ENFORCED, ENFORCED)));
        assertEquals(BASELINE, AuthMatrix.worst(List.of()));
        assertTrue(SAME_AS_BASELINE.finding());
        assertFalse(DIFFERS.finding());
    }

    @Test
    void credentialHeadersAreDropped() {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("authorization", "Bearer stale");
        headers.put("Cookie", "s=1");
        headers.put("X-Api-Key", "k");
        headers.put("X-Tenant", "acme");
        Map<String, String> kept = AuthMatrix.withoutCredentialHeaders(headers,
                List.of(AuthValues.header("x-api-key", "a"), AuthValues.ANONYMOUS));
        assertEquals(Map.of("X-Tenant", "acme"), kept);
    }
}
