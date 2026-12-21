package sekankodev.pl.sekankoauth.security.ratelimit;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * Limits for the public forms ({@code sekanko.rate-limit.*}): requests per IP address in a time window,
 * the temporary lock of a login after failed password attempts (per login and client address, and a coarser one
 * per login alone that also caps a distributed attack), and the limit of failed current-password checks
 * of a logged-in user (account page).
 */
@ConfigurationProperties("sekanko.rate-limit")
public record RateLimitProperties(Limit login, Limit register, Limit passwordReset, Limit loginLock, Limit loginLockPerLogin, Limit passwordCheck) {
    /**
     * @param maxAttempts requests (for {@code loginLock} and {@code loginLockPerLogin}: failed logins, for {@code passwordCheck}: failed checks per user) allowed in {@code window}
     */
    public record Limit(int maxAttempts, Duration window) {
    }
}
