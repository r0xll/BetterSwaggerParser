package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.r0xll.betterswagger.core.AuthMatrix;
import io.github.r0xll.betterswagger.core.Endpoint;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import javax.swing.SwingUtilities;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

/** Runs the bulk sender and the auth matrix headless against a fake target. */
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class BulkRunTest {

    static {
        System.setProperty("java.awt.headless", "true");
    }

    private static Endpoint ep(String path) {
        return new Endpoint("GET", path, path.substring(1), List.of(), List.of(), null, null);
    }

    @Test
    void matrixJudgesEveryCell() throws Exception {
        List<Endpoint> endpoints = List.of(ep("/orders"), ep("/admin/users"), ep("/me"));
        List<String> columns = List.of("admin", "user", "No auth");
        // [endpoint][column] -> {status, length}
        int[][][] answers = {
                {{200, 1000}, {200, 1010}, {401, 20}},   // user sees admin's data: bypass
                {{200, 500}, {403, 30}, {200, 500}},     // no credentials needed
                {{200, 900}, {200, 120}, {401, 20}},     // user gets a different 2xx
        };
        Map<HttpRequest, int[]> byRequest = new HashMap<>();
        List<BulkSender.Job> jobs = new ArrayList<>();
        for (int r = 0; r < endpoints.size(); r++) {
            for (int c = 0; c < columns.size(); c++) {
                HttpRequest req = Stubs.request("https://t" + endpoints.get(r).path() + "#" + c);
                byRequest.put(req, answers[r][c]);
                jobs.add(new BulkSender.Job(endpoints.get(r), columns.get(c), r, c, req));
            }
        }
        List<String> errors = Stubs.errors();
        MontoyaApi api = Stubs.api(req -> {
            int[] a = byRequest.get(req);
            return Stubs.exchange(req, a[0], a[1]);
        }, errors);
        BackgroundWorker worker = new BackgroundWorker(api);
        ResultsPanel[] panel = new ResultsPanel[1];
        SwingUtilities.invokeAndWait(() -> panel[0] = new ResultsPanel(api, worker, new RequestDispatcher(api)));

        CountDownLatch done = new CountDownLatch(1);
        BulkSender sender = new BulkSender(api, worker);
        SwingUtilities.invokeAndWait(() -> {
            BulkSender.Run run = sender.start(jobs, 4, 0, panel[0]::acceptMatrix, r -> {
                panel[0].finished(r);
                done.countDown();
            });
            panel[0].beginMatrix(run, endpoints, columns, 0, 2);
        });
        assertTrue(done.await(10, TimeUnit.SECONDS));
        SwingUtilities.invokeAndWait(() -> { }); // flush queued model updates

        ResultsPanel p = panel[0];
        assertEquals(9, p.responseCount());
        assertFalse(p.running());
        assertEquals(AuthMatrix.Verdict.SAME_AS_BASELINE, p.matrixResult(0));
        assertEquals(AuthMatrix.Verdict.NO_AUTH_NEEDED, p.matrixResult(1));
        assertEquals(AuthMatrix.Verdict.DIFFERS, p.matrixResult(2));
        assertEquals(2, p.matrixFindings());
        assertEquals("200 · 1000 B · baseline", p.matrixCell(0, 0));
        assertEquals("200 · 1010 B · same as baseline", p.matrixCell(0, 1));
        assertEquals("401 · 20 B · enforced", p.matrixCell(0, 2));
        assertEquals("403 · 30 B · enforced", p.matrixCell(1, 1));
        String csv = p.matrixCsv();
        assertTrue(csv.startsWith("\"Method\",\"Path\",\"Summary\",\"Result\",\"admin status\""), csv);
        assertTrue(csv.lines().skip(1).findFirst().orElseThrow().contains("no auth needed"), "worst rows first");
        assertTrue(errors.isEmpty(), errors.toString());
        worker.shutdown();
    }

    @Test
    void delayAndThreadsAreHonoured() throws Exception {
        AtomicInteger inFlight = new AtomicInteger();
        AtomicInteger maxInFlight = new AtomicInteger();
        Function<HttpRequest, HttpRequestResponse> slow = req -> {
            int now = inFlight.incrementAndGet();
            maxInFlight.accumulateAndGet(now, Math::max);
            try {
                Thread.sleep(30);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            inFlight.decrementAndGet();
            return Stubs.exchange(req, 200, 1);
        };
        MontoyaApi api = Stubs.api(slow, Stubs.errors());
        BackgroundWorker worker = new BackgroundWorker(api);
        List<BulkSender.Job> jobs = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            jobs.add(new BulkSender.Job(ep("/p" + i), "None", -1, -1, Stubs.request("https://t/p" + i)));
        }
        CountDownLatch done = new CountDownLatch(1);
        new BulkSender(api, worker).start(jobs, 3, 0, (src, r) -> { }, r -> done.countDown());
        assertTrue(done.await(10, TimeUnit.SECONDS));
        assertEquals(3, maxInFlight.get(), "never more than the thread count in flight");

        CountDownLatch paced = new CountDownLatch(1);
        long start = System.nanoTime();
        new BulkSender(api, worker).start(jobs.subList(0, 5), 5, 60, (src, r) -> { }, r -> paced.countDown());
        assertTrue(paced.await(10, TimeUnit.SECONDS));
        assertTrue((System.nanoTime() - start) / 1_000_000 >= 240, "4 gaps of 60 ms between 5 starts");
        worker.shutdown();
    }

    @Test
    void stopEndsTheRunAndFailuresAreReported() throws Exception {
        List<String> errors = Stubs.errors();
        MontoyaApi api = Stubs.api(req -> {
            if (req.url().endsWith("/boom")) {
                throw new IllegalStateException("connection refused");
            }
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return Stubs.exchange(req, 200, 1);
        }, errors);
        BackgroundWorker worker = new BackgroundWorker(api);
        List<BulkSender.Job> jobs = new ArrayList<>();
        jobs.add(new BulkSender.Job(ep("/boom"), "None", -1, -1, Stubs.request("https://t/boom")));
        for (int i = 0; i < 200; i++) {
            jobs.add(new BulkSender.Job(ep("/p" + i), "None", -1, -1, Stubs.request("https://t/p" + i)));
        }
        List<BulkSender.Result> results = new java.util.concurrent.CopyOnWriteArrayList<>();
        CountDownLatch done = new CountDownLatch(1);
        BulkSender.Run run = new BulkSender(api, worker).start(jobs, 1, 0, (src, r) -> results.add(r), r -> done.countDown());
        Thread.sleep(100);
        run.cancel();
        assertTrue(done.await(10, TimeUnit.SECONDS), "finish callback runs after a stop");
        assertTrue(run.cancelled());
        assertTrue(results.size() < jobs.size(), "stopped early: " + results.size());
        BulkSender.Result failed = results.get(0);
        assertEquals(-1, failed.status());
        assertEquals("connection refused", failed.error());
        assertTrue(errors.stream().anyMatch(e -> e.contains("/boom")), "failure written to the error stream");
        worker.shutdown();
    }

    @Test
    void clearDropsResultsStillInFlight() throws Exception {
        CountDownLatch sending = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        MontoyaApi api = Stubs.api(req -> {
            sending.countDown();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                // Burp's sendRequest is not interruptible either: keep going
            }
            return Stubs.exchange(req, 200, 1);
        }, Stubs.errors());
        BackgroundWorker worker = new BackgroundWorker(api);
        ResultsPanel[] panel = new ResultsPanel[1];
        SwingUtilities.invokeAndWait(() -> panel[0] = new ResultsPanel(api, worker, new RequestDispatcher(api)));
        List<BulkSender.Job> jobs = List.of(new BulkSender.Job(ep("/slow"), "None", -1, -1, Stubs.request("https://t/slow")));
        CountDownLatch done = new CountDownLatch(1);
        SwingUtilities.invokeAndWait(() -> {
            BulkSender.Run run = new BulkSender(api, worker).start(jobs, 1, 0, panel[0]::acceptResponse, r -> {
                panel[0].finished(r);
                done.countDown();
            });
            panel[0].beginResponses(run);
        });
        assertTrue(sending.await(5, TimeUnit.SECONDS));
        SwingUtilities.invokeAndWait(() -> panel[0].clear());
        release.countDown();
        assertTrue(done.await(10, TimeUnit.SECONDS));
        SwingUtilities.invokeAndWait(() -> { }); // flush queued model updates
        assertEquals(0, panel[0].responseCount(), "a result arriving after Clear is dropped");
        assertFalse(panel[0].running());
        worker.shutdown();
    }

    @Test
    void fourOhOneIsRetriedOnceWithTheReauthRequest() throws Exception {
        HttpRequest stale = Stubs.request("https://t/a#old");
        HttpRequest fresh = Stubs.request("https://t/a#new");
        HttpRequest denied = Stubs.request("https://t/b#old");
        MontoyaApi api = Stubs.api(req -> Stubs.exchange(req, req == fresh ? 200 : 401, 1), Stubs.errors());
        BackgroundWorker worker = new BackgroundWorker(api);
        List<BulkSender.Job> jobs = List.of(new BulkSender.Job(ep("/a"), "svc", -1, -1, stale),
                new BulkSender.Job(ep("/b"), "svc", -1, -1, denied));
        List<BulkSender.Result> results = new java.util.concurrent.CopyOnWriteArrayList<>();
        CountDownLatch done = new CountDownLatch(1);
        AtomicInteger asked = new AtomicInteger();
        new BulkSender(api, worker).start(jobs, 1, 0, (src, r) -> results.add(r), r -> done.countDown(),
                (job, sent) -> {
                    asked.incrementAndGet();
                    return sent == stale ? fresh : null;
                });
        assertTrue(done.await(10, TimeUnit.SECONDS));
        assertEquals(2, asked.get());
        assertEquals(200, results.get(0).status());
        assertEquals("401, token refreshed, retried", results.get(0).note());
        assertEquals(401, results.get(1).status(), "no retry offered: the 401 stands");
        assertEquals("", results.get(1).note());
        worker.shutdown();
    }
}
