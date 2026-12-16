package io.github.r0xll.betterswagger.core;

/**
 * Spaces out request starts across all sending threads: each call reserves the
 * next slot at least {@code intervalMillis} after the previous one and returns how
 * long the caller must wait for it. Thread-safe.
 */
public final class Pacer {

    private final long intervalMillis;
    private long next;

    public Pacer(long intervalMillis) {
        this.intervalMillis = Math.max(0, intervalMillis);
    }

    /** Reserve a start slot; returns the milliseconds to wait before starting. */
    public synchronized long reserve(long nowMillis) {
        long start = Math.max(nowMillis, next);
        next = start + intervalMillis;
        return start - nowMillis;
    }
}
