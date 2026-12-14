package sekankodev.pl.sekankoauth.security.ratelimit;

import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.util.Locale;

/**
 * Temporary lock of a login after too many wrong passwords (in memory). The lock lasts from the last failed
 * attempt; it is counted for every login, existing or not, so the lock message does not reveal which accounts exist.
 * Logins are compared case-insensitively, like everywhere else.
 */
@Slf4j
@Service
public class LoginAttemptService {
    private final AttemptCounter failures;

    public LoginAttemptService(RateLimitProperties properties) {
        RateLimitProperties.Limit lock = properties.loginLock();
        this.failures = new AttemptCounter(lock.maxAttempts(), lock.window(), true, Clock.systemUTC());
    }

    public boolean isLocked(String login) {
        return login != null && failures.isLimitReached(key(login));
    }

    public void reset(String login) {
        if (login != null) {
            failures.reset(key(login));
        }
    }

    /**
     * Only the login form: Discord logins never fail on a password.
     */
    @EventListener
    public void onBadCredentials(AuthenticationFailureBadCredentialsEvent event) {
        if (event.getAuthentication() instanceof UsernamePasswordAuthenticationToken authentication
                && authentication.getName() != null) {
            String key = key(authentication.getName());
            failures.record(key);
            if (failures.isLimitReached(key)) {
                log.warn("Login '{}' temporarily locked after too many failed attempts", authentication.getName());
            }
        }
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        reset(event.getAuthentication().getName());
    }

    private static String key(String login) {
        return login.strip().toLowerCase(Locale.ROOT);
    }
}
