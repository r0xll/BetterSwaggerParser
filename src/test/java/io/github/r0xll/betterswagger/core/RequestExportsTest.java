package io.github.r0xll.betterswagger.core;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class RequestExportsTest {

    static RequestBuilder.BuiltRequest build(Endpoint ep, String base) {
        return new RequestBuilder().build(ep, base, Map.of("X-Engagement", "it's \\ok"));
    }

    static final Endpoint GET = new Endpoint("GET", "/users/{id}", "Get user",
            List.of(new Param("id", Param.Location.PATH, true, "42"),
                    new Param("expand", Param.Location.QUERY, false, "roles")), List.of(), null, null);
    static final Endpoint POST = new Endpoint("POST", "/users", "Create user",
            List.of(new Param("dryRun", Param.Location.QUERY, false, "true")), List.of(),
            "{\"name\":\"O'Brien \\\\ co\",\"role\":\"user\"}", "application/json");
    static final Endpoint DELETE = new Endpoint("DELETE", "/users/{id}", "",
            List.of(new Param("id", Param.Location.PATH, true, "42")), List.of(), null, null);
    static final Endpoint FORM = new Endpoint("POST", "/login", "",
            List.of(), List.of(), "user=a&pass%5B%5D=b&bad%20name=c", "application/x-www-form-urlencoded");

    @Test
    void urlKeepsNonDefaultPortsAndBasePath() {
        assertEquals("https://api.example.com/v2/users/42?expand=roles",
                RequestExports.url(build(GET, "https://api.example.com/v2")));
        assertEquals("http://10.0.0.5:8080/users/42?expand=roles",
                RequestExports.url(build(GET, "http://10.0.0.5:8080")));
    }

    @Test
    void curlPosixQuoting() {
        String c = RequestExports.curl(build(POST, "https://api.example.com"), RequestExports.Shell.POSIX);
        assertTrue(c.startsWith("curl -sS -i -k -g --path-as-is \\\n  'https://api.example.com/users?dryRun=true'"), c);
        assertFalse(c.contains(" -X "), "POST with a body is curl's default: " + c);
        assertTrue(c.contains("-H 'X-Engagement: it'\\''s \\ok'"), c);
        assertTrue(c.contains("--data-binary '{\"name\":\"O'\\''Brien \\\\ co\",\"role\":\"user\"}'"), c);
        assertFalse(c.toLowerCase().contains("-h 'host:"), c);
        assertFalse(c.toLowerCase().contains("content-length"), c);
    }

    @Test
    void customHostIsKeptOnceAndDerivedHostLeftToCurl() {
        RequestBuilder.BuiltRequest vhost = new RequestBuilder().build(GET, "https://10.0.0.5",
                Map.of("host", "tenant.example"));
        assertEquals(1, vhost.raw.split("\r\n").length - vhost.raw.replaceAll("(?im)^host:.*\r\n", "")
                .split("\r\n").length, "one Host line: " + vhost.raw);
        assertTrue(vhost.raw.contains("\r\nHost: tenant.example\r\n"), vhost.raw);
        String c = RequestExports.curl(vhost, RequestExports.Shell.POSIX);
        assertTrue(c.contains("'https://10.0.0.5/users/42?expand=roles'"), c);
        assertTrue(c.contains("-H 'Host: tenant.example'"), c);

        String plain = RequestExports.curl(build(GET, "http://10.0.0.5:8080"), RequestExports.Shell.POSIX);
        assertFalse(plain.toLowerCase().contains("host:"), "the derived Host is curl's to set: " + plain);
    }

    @Test
    void curlFishQuoting() {
        String c = RequestExports.curl(build(POST, "https://api.example.com"), RequestExports.Shell.FISH);
        assertTrue(c.contains("-H 'X-Engagement: it\\'s \\\\ok'"), c);
        assertTrue(c.contains("--data-binary '{\"name\":\"O\\'Brien \\\\\\\\ co\",\"role\":\"user\"}'"), c);
    }

    @Test
    void methodsAndHead() {
        assertTrue(RequestExports.curl(build(DELETE, "https://h"), RequestExports.Shell.POSIX).contains(" -X DELETE"));
        assertFalse(RequestExports.curl(build(GET, "https://h"), RequestExports.Shell.POSIX).contains(" -X "));
        Endpoint head = new Endpoint("HEAD", "/x", "", List.of(), List.of(), null, null);
        String c = RequestExports.curl(build(head, "https://h"), RequestExports.Shell.POSIX);
        assertTrue(c.contains(" -I") && !c.contains("-X"), c);
    }

    @Test
    void scriptHasShebangAndLabels() {
        String s = RequestExports.curlScript(List.of(
                new RequestExports.Labeled("Get user\nrm -rf /", build(GET, "https://h"))), RequestExports.Shell.FISH);
        assertTrue(s.startsWith("#!/usr/bin/env fish\n"), s);
        assertTrue(s.contains("# Get user rm -rf /\ncurl "), "labels cannot break out of the comment: " + s);
    }

    @Test
    void listsAndWordlists() {
        var reqs = List.of(build(GET, "https://h/api/"), build(POST, "https://h/api/"),
                build(DELETE, "https://h/api/"), build(GET, "https://h/api/"));
        assertEquals("https://h/api/users/42?expand=roles\nhttps://h/api/users?dryRun=true\nhttps://h/api/users/42\n",
                RequestExports.urlList(reqs));
        assertEquals("users/42\nusers\n", RequestExports.pathWordlist(reqs, "https://h/api/"));
        assertEquals("api/users/42\napi/users\n", RequestExports.pathWordlist(reqs, "https://h"));
        assertEquals("dryRun\nexpand\nname\npass[]\nrole\nuser\n",
                RequestExports.parameterWordlist(List.of(GET, POST, DELETE, FORM)));
    }
}
