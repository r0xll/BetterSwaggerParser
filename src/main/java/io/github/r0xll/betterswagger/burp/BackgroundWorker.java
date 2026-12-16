package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Runs slow work (parsing, URL fetches, bulk sends) off the Swing Event Dispatch
 * Thread so Burp's UI stays responsive (BApp rule 3). Every submitted task is
 * wrapped so that exceptions on background threads are written to the extension
 * error stream &mdash; Burp does not report background exceptions itself.
 *
 * <p>The executor is shut down by {@link UnloadHandler} on unload (BApp rule 4).
 */
final class BackgroundWorker {

    private final MontoyaApi api;
    private final ExecutorService executor;
    /** Pools created for bulk runs; all are terminated on unload too. */
    private final List<ExecutorService> pools = new CopyOnWriteArrayList<>();

    BackgroundWorker(MontoyaApi api) {
        this.api = api;
        this.executor = Executors.newFixedThreadPool(
                Math.max(2, Runtime.getRuntime().availableProcessors()),
                new ThreadFactory() {
                    private final AtomicInteger n = new AtomicInteger(1);
                    @Override
                    public Thread newThread(Runnable r) {
                        Thread t = new Thread(r, "BetterSwaggerParser-worker-" + n.getAndIncrement());
                        t.setDaemon(true);
                        return t;
                    }
                });
    }

    /** Submit a task; any Throwable is logged to the error stream, never lost. */
    void submit(String taskName, Runnable task) {
        if (executor.isShutdown()) {
            return;
        }
        executor.submit(() -> {
            try {
                task.run();
            } catch (Throwable t) {
                // BApp rule 3: Burp does not catch background exceptions.
                api.logging().logToError("Background task failed: " + taskName, t);
            }
        });
    }

    /**
     * A dedicated pool of {@code threads} daemon threads for one bulk run (its
     * concurrency setting). The caller shuts it down when the run ends; any pool
     * still alive is terminated on unload (BApp rule 4).
     */
    ExecutorService newPool(String name, int threads) {
        pools.removeIf(ExecutorService::isTerminated);
        AtomicInteger n = new AtomicInteger(1);
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, threads), r -> {
            Thread t = new Thread(r, "BetterSwaggerParser-" + name + "-" + n.getAndIncrement());
            t.setDaemon(true);
            return t;
        });
        pools.add(pool);
        return pool;
    }

    /** Log a background failure to the extension error stream (BApp rule 3). */
    void logError(String message, Throwable t) {
        api.logging().logToError(message, t);
    }

    /** Terminate all background threads (BApp rule 4). */
    void shutdown() {
        for (ExecutorService pool : pools) {
            pool.shutdownNow();
        }
        executor.shutdownNow();
        try {
            executor.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
