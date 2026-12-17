package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.r0xll.betterswagger.core.Endpoint;
import io.github.r0xll.betterswagger.core.Pacer;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Sends a batch of requests through Burp's networking (BApp rule 5) on a
 * dedicated pool with the user's thread count, spacing request starts by the
 * user's delay. Results are handed to a callback; each exchange is first moved
 * to a temporary file ({@link HttpRequestResponse#copyToTempFile()}) so large runs
 * do not hold responses in memory (BApp rule 7). Never runs on the EDT (rule 3);
 * the pool is stopped when the run ends, is cancelled, or the extension unloads
 * (rule 4).
 */
final class BulkSender {

    /**
     * One request to send; {@code row} / {@code column} place it in the auth matrix (-1 outside it).
     * {@code check}, when set, runs on the sending thread on the stored exchange and returns a note
     * for the Results table (e.g. response-schema mismatches); it must not keep the exchange.
     */
    record Job(Endpoint endpoint, String profile, int row, int column, HttpRequest request,
               Function<HttpRequestResponse, String> check) {
        Job(Endpoint endpoint, String profile, int row, int column, HttpRequest request) {
            this(endpoint, profile, row, column, request, null);
        }
    }

    /** Outcome of one job: status is -1 when there was no response. */
    record Result(Job job, HttpRequestResponse exchange, int status, int length, long millis, String error,
                  String note) {
        Result(Job job, HttpRequestResponse exchange, int status, int length, long millis, String error) {
            this(job, exchange, status, length, millis, error, "");
        }
    }

    /**
     * Called on the sending thread when a request got a 401: returns the request to
     * send once more (typically with a refreshed token), or null to keep the 401.
     */
    interface Reauth {
        HttpRequest retry(Job job, HttpRequest sent);
    }

    /** A running batch. */
    static final class Run {
        private final AtomicBoolean cancelled = new AtomicBoolean();
        private final ExecutorService pool;
        private final int total;
        private final AtomicInteger done = new AtomicInteger();

        private Run(ExecutorService pool, int total) {
            this.pool = pool;
            this.total = total;
        }

        void cancel() {
            cancelled.set(true);
            pool.shutdownNow();
        }

        boolean cancelled() {
            return cancelled.get();
        }

        int total() {
            return total;
        }

        int done() {
            return done.get();
        }
    }

    private static final int MAX_LOGGED_ERRORS = 20;

    private final MontoyaApi api;
    private final BackgroundWorker worker;

    BulkSender(MontoyaApi api, BackgroundWorker worker) {
        this.api = api;
        this.worker = worker;
    }

    /**
     * Start sending; {@code onResult} runs on a pool thread for every job, and
     * {@code onFinished} once, after the last one (also after a cancel).
     */
    Run start(List<Job> jobs, int threads, long delayMillis, BiConsumer<Run, Result> onResult,
            Consumer<Run> onFinished) {
        return start(jobs, threads, delayMillis, onResult, onFinished, null);
    }

    /** As above; with {@code reauth}, a 401 is retried once with the request it returns. */
    Run start(List<Job> jobs, int threads, long delayMillis, BiConsumer<Run, Result> onResult,
            Consumer<Run> onFinished, Reauth reauth) {
        int poolSize = Math.max(1, Math.min(threads, Math.max(1, jobs.size())));
        ExecutorService pool = worker.newPool("send", poolSize);
        Run run = new Run(pool, jobs.size());
        Pacer pacer = new Pacer(delayMillis);
        AtomicInteger next = new AtomicInteger();
        AtomicInteger running = new AtomicInteger(poolSize);
        AtomicInteger logged = new AtomicInteger();
        for (int t = 0; t < poolSize; t++) {
            pool.submit(() -> {
                try {
                    while (!run.cancelled() && !Thread.currentThread().isInterrupted()) {
                        int i = next.getAndIncrement();
                        if (i >= jobs.size()) {
                            break;
                        }
                        pacer.acquire(); // one start at a time, re-checked after waking
                        if (run.cancelled()) {
                            break;
                        }
                        Result result = send(jobs.get(i), logged, reauth);
                        run.done.incrementAndGet();
                        onResult.accept(run, result);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (Throwable t1) {
                    worker.logError("Bulk send failed", t1);
                } finally {
                    if (running.decrementAndGet() == 0) {
                        pool.shutdown();
                        try {
                            onFinished.accept(run);
                        } catch (RuntimeException e) {
                            worker.logError("Bulk send completion failed", e);
                        }
                    }
                }
            });
        }
        return run;
    }

    private String note(Job job, HttpRequestResponse stored) {
        if (job.check() == null) {
            return "";
        }
        try {
            String note = job.check().apply(stored);
            return note == null ? "" : note;
        } catch (RuntimeException e) {
            worker.logError("Response check failed: " + job.endpoint().method() + " " + job.endpoint().path(), e);
            return "";
        }
    }

    private Result send(Job job, AtomicInteger logged, Reauth reauth) {
        long start = System.nanoTime();
        try {
            HttpRequestResponse exchange = api.http().sendRequest(job.request());
            String retried = "";
            if (reauth != null && exchange != null && exchange.hasResponse() && exchange.response().statusCode() == 401) {
                HttpRequest again = null;
                try {
                    again = reauth.retry(job, job.request());
                } catch (RuntimeException e) {
                    worker.logError("Token refresh after 401 failed", e);
                }
                if (again != null) {
                    exchange = api.http().sendRequest(again);
                    retried = "401, token refreshed, retried";
                }
            }
            long millis = (System.nanoTime() - start) / 1_000_000;
            if (exchange == null || !exchange.hasResponse()) {
                return new Result(job, exchange == null ? null : exchange.copyToTempFile(), -1, 0, millis,
                        "no response");
            }
            HttpRequestResponse stored = exchange.copyToTempFile();
            String note = note(job, stored);
            if (!retried.isEmpty()) {
                note = note.isEmpty() ? retried : retried + "; " + note;
            }
            return new Result(job, stored, stored.response().statusCode(), stored.response().body().length(),
                    millis, null, note);
        } catch (RuntimeException e) {
            if (logged.incrementAndGet() <= MAX_LOGGED_ERRORS) {
                worker.logError("Request failed: " + job.endpoint().method() + " " + job.endpoint().path(), e);
            }
            return new Result(job, null, -1, 0, (System.nanoTime() - start) / 1_000_000,
                    e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
        }
    }
}
