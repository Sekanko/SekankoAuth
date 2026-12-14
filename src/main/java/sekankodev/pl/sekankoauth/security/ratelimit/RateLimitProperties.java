package sekankodev.pl.sekankoauth.security.ratelimit;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * Limits for the public forms ({@code sekanko.rate-limit.*}): requests per IP address in a time window,
 * and the temporary lock of a login after failed password attempts.
 */
@ConfigurationProperties("sekanko.rate-limit")
public record RateLimitProperties(Limit login, Limit register, Limit passwordReset, Limit loginLock) {
    /**
     * @param maxAttempts requests (for {@code loginLock}: failed logins) allowed in {@code window}
     */
    public record Limit(int maxAttempts, Duration window) {
    }
}
