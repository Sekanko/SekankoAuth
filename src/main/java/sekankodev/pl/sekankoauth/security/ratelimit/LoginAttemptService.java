package sekankodev.pl.sekankoauth.security.ratelimit;

import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.util.Locale;

/**
 * Temporary lock of a login after too many wrong passwords (in memory). The lock lasts from the last failed
 * attempt; it is counted for every login, existing or not, so the lock message does not reveal which accounts exist.
 * Logins are compared case-insensitively, like everywhere else.
 * <p>
 * The lock is per login and client address (an IPv6 address counts as its /64 network, see {@link ClientAddressKey}),
 * so someone who only knows a login cannot keep the owner locked out from elsewhere. A second, much more generous lock
 * per login alone (any address) caps a guessing attack spread over many addresses.
 */
@Slf4j
@Service
public class LoginAttemptService {
    private static final String UNKNOWN_ADDRESS = "unknown";
    private static final char KEY_SEPARATOR = '\n';

    private final AttemptCounter failures;
    private final AttemptCounter failuresPerLogin;

    public LoginAttemptService(RateLimitProperties properties) {
        RateLimitProperties.Limit lock = properties.loginLock();
        this.failures = new AttemptCounter(lock.maxAttempts(), lock.window(), true, Clock.systemUTC());
        RateLimitProperties.Limit perLogin = properties.loginLockPerLogin();
        this.failuresPerLogin = new AttemptCounter(perLogin.maxAttempts(), perLogin.window(), true, Clock.systemUTC());
    }

    /**
     * Locked for this address, or for any address by too many failures overall.
     */
    public boolean isLocked(String login, String ip) {
        return login != null && (failures.isLimitReached(key(login, ip)) || failuresPerLogin.isLimitReached(loginKey(login)));
    }

    /**
     * Lifts both locks of the login for every IP address (after a password reset).
     */
    public void reset(String login) {
        if (login != null) {
            failuresPerLogin.reset(loginKey(login));
            failures.resetMatching(key -> key.startsWith(loginPrefix(login)));
        }
    }

    /**
     * Only the login form: Discord logins never fail on a password.
     */
    @EventListener
    public void onBadCredentials(AuthenticationFailureBadCredentialsEvent event) {
        if (event.getAuthentication() instanceof UsernamePasswordAuthenticationToken authentication
                && authentication.getName() != null) {
            String key = key(authentication.getName(), remoteAddress(authentication));
            failures.record(key);
            failuresPerLogin.record(loginKey(authentication.getName()));
            if (failures.isLimitReached(key) || failuresPerLogin.isLimitReached(loginKey(authentication.getName()))) {
                log.warn("Login {} temporarily locked after too many failed attempts", mask(authentication.getName()));
            }
        }
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        String login = event.getAuthentication().getName();
        if (login != null) {
            failures.reset(key(login, remoteAddress(event.getAuthentication())));
            failuresPerLogin.reset(loginKey(login));
        }
    }

    /**
     * Logins are not logged verbatim: users sometimes type the password into the login field.
     */
    static String mask(String login) {
        String stripped = login.strip();
        return stripped.substring(0, Math.min(2, stripped.length())) + "*** (" + stripped.length() + " chars)";
    }

    private static String remoteAddress(Authentication authentication) {
        return authentication.getDetails() instanceof WebAuthenticationDetails details && details.getRemoteAddress() != null
                ? details.getRemoteAddress()
                : UNKNOWN_ADDRESS;
    }

    private static String key(String login, String ip) {
        return loginPrefix(login) + ClientAddressKey.of(ip);
    }

    private static String loginKey(String login) {
        return login.strip().toLowerCase(Locale.ROOT);
    }

    private static String loginPrefix(String login) {
        return loginKey(login) + KEY_SEPARATOR;
    }
}
