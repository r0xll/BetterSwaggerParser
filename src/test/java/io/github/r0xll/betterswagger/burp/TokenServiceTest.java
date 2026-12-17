package io.github.r0xll.betterswagger.burp;

import io.github.r0xll.betterswagger.core.AuthProfile;
import io.github.r0xll.betterswagger.core.SpecException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

@Timeout(value = 30, unit = TimeUnit.SECONDS)
class TokenServiceTest {

    private static AuthProfile cc() {
        return new AuthProfile("svc", AuthProfile.Type.OAUTH2_CLIENT_CREDENTIALS, "", "", "", "", null, "",
                "https://idp.example.com/token", "id", "secret", "", false, "old", 0);
    }

    @Test
    void refreshPrefersTheRefreshTokenAndKeepsItUnlessRotated() {
        List<String> bodies = new CopyOnWriteArrayList<>();
        List<AuthProfile> updates = new CopyOnWriteArrayList<>();
        TokenService s = new TokenService((url, headers, body) -> {
            bodies.add(body);
            return new Object[]{200, body.contains("refresh_token=r1")
                    ? "{\"access_token\":\"a2\",\"expires_in\":60}"
                    : "{\"access_token\":\"a3\",\"refresh_token\":\"r9\"}"};
        }, updates::add, () -> 1_000);
        AuthProfile p = cc().withTokens("a1", 0, "r1");
        AuthProfile next = s.refresh(p);
        assertEquals("a2", next.accessToken());
        assertEquals("r1", next.refreshToken(), "not rotated: kept");
        assertEquals(61_000, next.expiresAtMillis());
        assertTrue(bodies.get(0).startsWith("grant_type=refresh_token"));
        assertEquals(List.of(next), updates);

        AuthProfile fresh = s.refresh(cc());
        assertEquals("a3", fresh.accessToken());
        assertEquals("r9", fresh.refreshToken());
        assertTrue(bodies.get(1).startsWith("grant_type=client_credentials"));
    }

    @Test
    void rejectedRefreshFallsBackOnlyWhereThePrimaryGrantWorks() {
        TokenService s = new TokenService((url, headers, body) -> body.startsWith("grant_type=refresh_token")
                ? new Object[]{400, "{\"error\":\"invalid_grant\"}"}
                : new Object[]{200, "{\"access_token\":\"cc\"}"}, p -> { }, () -> 0);
        assertEquals("cc", s.refresh(cc().withTokens("x", 0, "dead")).accessToken());

        AuthProfile code = AuthProfile.of("u", AuthProfile.Type.OAUTH2_AUTH_CODE).withTokens("x", 0, "dead");
        code = new AuthProfile(code.name(), code.type(), "", "", "", "", null, "", "https://idp/token", "spa", "",
                "", false, "x", 0, "dead", "https://idp/authorize", "");
        AuthProfile finalCode = code;
        SpecException e = assertThrows(SpecException.class, () -> s.refresh(finalCode));
        assertTrue(e.getMessage().contains("authorize again"), e.getMessage());
        AuthProfile noRefresh = finalCode.withTokens("x", 0, "");
        assertThrows(SpecException.class, () -> s.refresh(noRefresh));
    }

    @Test
    void manyThreadsGetOneRefreshAndARealFourOhOneIsNotRetriedForever() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        AtomicLong now = new AtomicLong(1_000_000);
        TokenService s = new TokenService((url, headers, body) -> {
            calls.incrementAndGet();
            return new Object[]{200, "{\"access_token\":\"new" + calls.get() + "\"}"};
        }, p -> { }, now::get);
        int threads = 8;
        CountDownLatch go = new CountDownLatch(1);
        List<String> seen = new CopyOnWriteArrayList<>();
        List<Thread> all = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            Thread t = new Thread(() -> {
                try {
                    go.await();
                    AuthProfile fresh = s.refreshAfter401(cc(), "old");
                    seen.add(fresh == null ? "null" : fresh.accessToken());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            all.add(t);
            t.start();
        }
        go.countDown();
        for (Thread t : all) {
            t.join();
        }
        assertEquals(1, calls.get(), "one refresh for all threads");
        assertEquals(threads, seen.stream().filter("new1"::equals).count());

        assertNull(s.refreshAfter401(cc(), "new1"), "the fresh token was refused too: keep the 401");
        assertEquals(1, calls.get());
        now.addAndGet(TokenService.MIN_REFRESH_INTERVAL_MILLIS);
        assertEquals("new2", s.refreshAfter401(cc(), "new1").accessToken(), "later, a refresh is allowed again");

        AuthProfile bearer = AuthProfile.of("b", AuthProfile.Type.BEARER);
        assertNull(s.refreshAfter401(bearer, "x"), "static tokens cannot be refreshed");
    }
}
