package sekankodev.pl.sekankoauth.security.ratelimit;

import org.springframework.security.authentication.LockedException;

/**
 * Too many wrong passwords for the login in a short time (see {@link LoginAttemptService}).
 */
public class LoginTemporarilyLockedException extends LockedException {
    public LoginTemporarilyLockedException() {
        super("Too many failed login attempts, try again later");
    }
}
