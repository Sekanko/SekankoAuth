package sekankodev.pl.sekankoauth.security.ratelimit;

import org.springframework.stereotype.Service;

import java.time.Clock;
import java.util.Locale;

/**
 * Limits failed "current password" checks of a logged-in user (changing the password or e-mail, deleting the
 * account), so a hijacked session cannot be used to guess the password. In memory, counted per user from the last
 * failed attempt; a successful check clears the counter.
 */
@Service
public class PasswordCheckLimiter {
    private final AttemptCounter failures;

    public PasswordCheckLimiter(RateLimitProperties properties) {
        RateLimitProperties.Limit limit = properties.passwordCheck();
        this.failures = new AttemptCounter(limit.maxAttempts(), limit.window(), true, Clock.systemUTC());
    }

    public boolean isBlocked(String login) {
        return failures.isLimitReached(key(login));
    }

    public void recordFailure(String login) {
        failures.record(key(login));
    }

    public void reset(String login) {
        failures.reset(key(login));
    }

    private static String key(String login) {
        return login.strip().toLowerCase(Locale.ROOT);
    }
}
