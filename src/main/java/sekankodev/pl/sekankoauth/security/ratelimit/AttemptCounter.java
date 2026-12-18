package sekankodev.pl.sekankoauth.security.ratelimit;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.function.Predicate;

/**
 * In-memory counter of attempts per key (IP address, login) in a time window. State is lost on restart and
 * not shared between instances - enough to slow down guessing from one machine.
 * <p>
 * The window starts with the first attempt ({@code slidingFromLastAttempt = false}) or is extended by every
 * attempt ({@code true}, used for the login lock: it lasts from the last failed attempt).
 */
public class AttemptCounter {
    /**
     * Above this many keys expired entries are removed on the next write, so the map cannot grow without bounds.
     */
    private static final int CLEANUP_THRESHOLD = 10_000;

    private record Window(Instant start, int attempts) {
    }

    private final ConcurrentMap<String, Window> windows = new ConcurrentHashMap<>();
    private final int maxAttempts;
    private final Duration window;
    private final boolean slidingFromLastAttempt;
    private final Clock clock;

    public AttemptCounter(int maxAttempts, Duration window, boolean slidingFromLastAttempt, Clock clock) {
        if (maxAttempts < 1 || window.isNegative() || window.isZero()) {
            throw new IllegalArgumentException("maxAttempts must be >= 1 and window positive");
        }
        this.maxAttempts = maxAttempts;
        this.window = window;
        this.slidingFromLastAttempt = slidingFromLastAttempt;
        this.clock = clock;
    }

    /**
     * Counts an attempt; returns {@code false} when the limit was already reached (the attempt is not counted then).
     */
    public boolean tryAcquire(String key) {
        Instant now = clock.instant();
        boolean[] allowed = {false};
        windows.compute(key, (k, current) -> {
            if (current == null || isExpired(current, now)) {
                allowed[0] = true;
                return new Window(now, 1);
            }
            if (current.attempts() >= maxAttempts) {
                return current;
            }
            allowed[0] = true;
            return new Window(slidingFromLastAttempt ? now : current.start(), current.attempts() + 1);
        });
        cleanUpIfLarge(now);
        return allowed[0];
    }

    /**
     * Counts an attempt without checking the limit (e.g. a failed login).
     */
    public void record(String key) {
        Instant now = clock.instant();
        windows.compute(key, (k, current) -> current == null || isExpired(current, now)
                ? new Window(now, 1)
                : new Window(slidingFromLastAttempt ? now : current.start(), current.attempts() + 1));
        cleanUpIfLarge(now);
    }

    public boolean isLimitReached(String key) {
        Window current = windows.get(key);
        return current != null && !isExpired(current, clock.instant()) && current.attempts() >= maxAttempts;
    }

    /**
     * Seconds until the key can be used again, at least 1.
     */
    public long secondsUntilReset(String key) {
        Window current = windows.get(key);
        if (current == null) {
            return 1;
        }
        long seconds = Duration.between(clock.instant(), current.start().plus(window)).toSeconds();
        return Math.max(1, seconds);
    }

    public void reset(String key) {
        windows.remove(key);
    }

    /**
     * Removes every key matching the predicate.
     */
    public void resetMatching(Predicate<String> keys) {
        windows.keySet().removeIf(keys);
    }

    private boolean isExpired(Window current, Instant now) {
        return !current.start().plus(window).isAfter(now);
    }

    private void cleanUpIfLarge(Instant now) {
        if (windows.size() > CLEANUP_THRESHOLD) {
            windows.values().removeIf(current -> isExpired(current, now));
        }
    }
}
