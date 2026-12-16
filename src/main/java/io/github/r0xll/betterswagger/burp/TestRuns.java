package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.http.message.HttpRequestResponse;
import io.github.r0xll.betterswagger.core.AuthValues;
import io.github.r0xll.betterswagger.core.Endpoint;
import io.github.r0xll.betterswagger.core.MassAssignment;
import io.github.r0xll.betterswagger.core.NegativeTests;
import io.github.r0xll.betterswagger.core.ResponseValidator;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Builds the jobs for Send &amp; collect, negative tests and mass-assignment probes,
 * each with a response check that fills the Results table's Note column. Checks run
 * on the sending thread, read the stored response once and keep nothing.
 */
final class TestRuns {

    /** Above this many negative-test requests in one run, the run is refused (select fewer endpoints). */
    static final int MAX_NEGATIVE_JOBS = 5000;

    private TestRuns() { }

    /** Where requests go and with what. */
    record Target(RequestDispatcher dispatcher, String baseUrl, Map<String, String> headers, AuthValues auth,
                  String profile, Consumer<String> buildError) { }

    /** Plain sends, with each response compared to its documented schema. */
    static List<BulkSender.Job> collect(List<Endpoint> endpoints, Target t) {
        List<BulkSender.Job> jobs = new ArrayList<>();
        for (Endpoint ep : endpoints) {
            add(jobs, ep, t.profile(), t, schemaCheck(ep));
        }
        return jobs;
    }

    /** One request per broken constraint, per endpoint. */
    static List<BulkSender.Job> negative(List<Endpoint> endpoints, Target t, int perEndpoint) {
        List<BulkSender.Job> jobs = new ArrayList<>();
        for (Endpoint ep : endpoints) {
            for (NegativeTests.Mutant m : NegativeTests.generate(ep, perEndpoint)) {
                if (jobs.size() >= MAX_NEGATIVE_JOBS) {
                    return jobs;
                }
                Function<HttpRequestResponse, String> schema = schemaCheck(m.endpoint());
                add(jobs, m.endpoint(), m.label(), t, rr -> join(negativeVerdict(status(rr)), schema.apply(rr)));
            }
        }
        return jobs;
    }

    /** One probe per writing JSON endpoint; null entries skipped. */
    static List<BulkSender.Job> massAssignment(List<Endpoint> endpoints, List<Endpoint> all, Target t,
                                               boolean includeCommon) {
        List<BulkSender.Job> jobs = new ArrayList<>();
        for (Endpoint ep : endpoints) {
            MassAssignment.Probe probe = MassAssignment.build(ep, all, includeCommon);
            if (probe != null) {
                add(jobs, probe.endpoint(), probe.label(), t, rr -> massVerdict(probe, rr));
            }
        }
        return jobs;
    }

    // ---- Checks --------------------------------------------------------------------

    static Function<HttpRequestResponse, String> schemaCheck(Endpoint endpoint) {
        return rr -> {
            byte[] body = body(rr);
            return body == null ? "" : ResponseValidator.check(endpoint, status(rr), body).summary();
        };
    }

    static String negativeVerdict(int status) {
        if (status >= 500) {
            return "5xx: unhandled input";
        }
        if (status >= 200 && status < 300) {
            return "2xx: invalid input accepted";
        }
        return "";
    }

    static String massVerdict(MassAssignment.Probe probe, HttpRequestResponse rr) {
        int status = status(rr);
        byte[] body = body(rr);
        List<String> echoed = body == null ? List.of() : MassAssignment.reflected(probe, body);
        if (!echoed.isEmpty()) {
            return "reflected: " + String.join(", ", echoed);
        }
        if (status >= 200 && status < 300) {
            return "2xx: accepted; re-read the resource to confirm";
        }
        return status >= 500 ? "5xx: unhandled input" : "";
    }

    private static int status(HttpRequestResponse rr) {
        return rr != null && rr.hasResponse() ? rr.response().statusCode() : -1;
    }

    /** The response body when small enough to check; null otherwise. */
    private static byte[] body(HttpRequestResponse rr) {
        if (rr == null || !rr.hasResponse()) {
            return null;
        }
        var body = rr.response().body();
        if (body == null || body.length() == 0 || body.length() > 2 * 1024 * 1024) {
            return null;
        }
        return body.getBytes();
    }

    private static String join(String a, String b) {
        if (a.isEmpty()) {
            return b;
        }
        return b.isEmpty() ? a : a + "; " + b;
    }

    private static void add(List<BulkSender.Job> jobs, Endpoint ep, String label, Target t,
                            Function<HttpRequestResponse, String> check) {
        try {
            jobs.add(new BulkSender.Job(ep, label, -1, -1,
                    t.dispatcher().toHttpRequest(ep, t.baseUrl(), t.headers(), t.auth()), check));
        } catch (RuntimeException ex) {
            t.buildError().accept("Failed to build request for " + ep.method() + " " + ep.path() + ": "
                    + ex.getMessage());
        }
    }
}
