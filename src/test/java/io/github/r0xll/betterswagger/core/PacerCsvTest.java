package io.github.r0xll.betterswagger.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PacerCsvTest {

    /** A clock that only moves when told to, or when someone sleeps (optionally oversleeping). */
    private static final class FakeClock implements Pacer.Clock {
        long now = 1_000_000_000L;
        long oversleep;
        final List<Long> sleeps = new java.util.ArrayList<>();

        @Override public long nanoTime() { return now; }

        @Override
        public void sleep(long nanos) {
            sleeps.add(nanos / 1_000_000);
            now += nanos + oversleep;
        }
    }

    @Test
    void pacerSpacesStarts() throws Exception {
        FakeClock clock = new FakeClock();
        Pacer pacer = new Pacer(100, clock);
        pacer.acquire();
        assertEquals(List.of(), clock.sleeps, "first caller goes at once");
        pacer.acquire();
        assertEquals(List.of(100L), clock.sleeps, "second caller waits one interval");
        clock.now += 50_000_000L;
        pacer.acquire();
        assertEquals(List.of(100L, 50L), clock.sleeps, "third waits for the rest of the interval");
        clock.now += 5_000_000_000L;
        pacer.acquire();
        pacer.acquire();
        assertEquals(List.of(100L, 50L, 100L), clock.sleeps, "idle time is not banked");
        Pacer none = new Pacer(0, clock);
        none.acquire();
        none.acquire();
        assertEquals(3, clock.sleeps.size());
    }

    @Test
    void lateWakeUpsDoNotBurst() throws Exception {
        FakeClock clock = new FakeClock();
        clock.oversleep = 400_000_000L; // every sleep overruns by 400 ms (GC pause)
        Pacer pacer = new Pacer(100, clock);
        List<Long> starts = new java.util.ArrayList<>();
        for (int i = 0; i < 4; i++) {
            pacer.acquire();
            starts.add(clock.now);
        }
        for (int i = 1; i < starts.size(); i++) {
            assertTrue(starts.get(i) - starts.get(i - 1) >= 100_000_000L, "gap measured from the actual start");
        }
    }

    @Test
    void concurrentCallersAreSpaced() throws Exception {
        Pacer pacer = new Pacer(25);
        List<Long> starts = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        List<Thread> threads = new java.util.ArrayList<>();
        long t0 = System.nanoTime();
        for (int i = 0; i < 6; i++) {
            Thread t = new Thread(() -> {
                try {
                    pacer.acquire();
                    starts.add(System.nanoTime());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            threads.add(t);
            t.start();
        }
        for (Thread t : threads) {
            t.join(5000);
        }
        assertEquals(6, starts.size());
        assertTrue((System.nanoTime() - t0) / 1_000_000 >= 125, "5 gaps of 25 ms between 6 starts");
    }

    @Test
    void csvQuotesAndNeutralisesFormulas() {
        assertEquals("\"GET\",\"/a\"\"b\",\"'=HYPERLINK(1)\",\"'-2+3\",\"200\",\"'@x\"\r\n",
                Csv.row(List.of("GET", "/a\"b", "=HYPERLINK(1)", "-2+3", 200, "@x")));
        assertEquals("\"-1\"", Csv.cell(-1), "numbers are not prefixed");
        assertEquals("\"\"", Csv.cell(null));
    }
}
