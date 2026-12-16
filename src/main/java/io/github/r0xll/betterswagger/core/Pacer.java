package io.github.r0xll.betterswagger.core;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Spaces out request starts across all sending threads. {@link #acquire()} blocks
 * until at least {@code intervalMillis} have passed since the previous caller was
 * let through, and callers are let through one at a time, so threads that wake up
 * late (GC pause, busy scheduler) cannot start together. The interval is measured
 * from when the previous caller actually went, and idle time is not banked.
 * Thread-safe.
 */
public final class Pacer {

    /** Time source, replaceable in tests. */
    public interface Clock {
        long nanoTime();

        void sleep(long nanos) throws InterruptedException;
    }

    private static final Clock SYSTEM = new Clock() {
        @Override
        public long nanoTime() {
            return System.nanoTime();
        }

        @Override
        public void sleep(long nanos) throws InterruptedException {
            TimeUnit.NANOSECONDS.sleep(nanos);
        }
    };

    private final long intervalNanos;
    private final Clock clock;
    private final ReentrantLock lock = new ReentrantLock(true);
    private boolean started;
    private long lastNanos;

    public Pacer(long intervalMillis) {
        this(intervalMillis, SYSTEM);
    }

    public Pacer(long intervalMillis, Clock clock) {
        this.intervalNanos = TimeUnit.MILLISECONDS.toNanos(Math.max(0, intervalMillis));
        this.clock = clock;
    }

    /** Wait for this caller's turn; returns once it may start. Interruptible (cancel / unload). */
    public void acquire() throws InterruptedException {
        if (intervalNanos == 0) {
            return;
        }
        lock.lockInterruptibly();
        try {
            if (started) {
                long wait;
                while ((wait = lastNanos + intervalNanos - clock.nanoTime()) > 0) {
                    clock.sleep(wait);
                }
            }
            started = true;
            lastNanos = clock.nanoTime();
        } finally {
            lock.unlock();
        }
    }
}
