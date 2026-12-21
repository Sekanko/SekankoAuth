package sekankodev.pl.sekankoauth.security.ratelimit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class PasswordCheckLimiterTest {
    private PasswordCheckLimiter limiter;

    @BeforeEach
    void setUp() {
        RateLimitProperties.Limit unused = new RateLimitProperties.Limit(1, Duration.ofMinutes(1));
        limiter = new PasswordCheckLimiter(new RateLimitProperties(unused, unused, unused, unused, unused,
                new RateLimitProperties.Limit(2, Duration.ofMinutes(15))));
    }

    @Test
    void blocksAUserAfterTheLimitOfFailures() {
        limiter.recordFailure("Johnny");
        assertThat(limiter.isBlocked("johnny")).isFalse();

        limiter.recordFailure("johnny");

        assertThat(limiter.isBlocked("JOHNNY")).isTrue();
        assertThat(limiter.isBlocked("other")).isFalse();
    }

    @Test
    void resetClearsTheCounter() {
        limiter.recordFailure("johnny");
        limiter.recordFailure("johnny");

        limiter.reset("johnny");

        assertThat(limiter.isBlocked("johnny")).isFalse();
    }
}
