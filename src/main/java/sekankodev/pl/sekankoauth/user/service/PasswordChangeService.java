package sekankodev.pl.sekankoauth.user.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.common.util.SecureTokens;
import sekankodev.pl.sekankoauth.user.event.CredentialsChangedEvent;
import sekankodev.pl.sekankoauth.user.event.PasswordInvalidatedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

/**
 * Password change from the account page (the reset by e-mail is in the passwordreset package) and the invalidation
 * of a password by an administrator.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PasswordChangeService {
    public enum PasswordChangeResult { CHANGED, WRONG_PASSWORD, NOT_SUPPORTED }

    private final SekankoUserRepository userRepo;
    private final PasswordEncoder passwordEncoder;
    private final ApplicationEventPublisher eventPublisher;

    /**
     * The new password must already be validated ({@code PasswordPolicy}); the current one is required,
     * so a session left open on someone else's computer is not enough to take the account over. Other sessions
     * and tokens of client applications are revoked ({@link CredentialsChangedEvent}).
     */
    @Transactional
    public PasswordChangeResult changePassword(String login, String currentPassword, String newPassword) {
        SekankoUser user = userRepo.findByLogin(login).orElse(null);
        if (user == null || !user.hasLocalPassword()) {
            return PasswordChangeResult.NOT_SUPPORTED;
        }
        if (currentPassword == null || !passwordEncoder.matches(currentPassword, user.getPassword())) {
            return PasswordChangeResult.WRONG_PASSWORD;
        }
        user.setPassword(passwordEncoder.encode(newPassword));
        eventPublisher.publishEvent(new CredentialsChangedEvent(user.getLogin(), user.verifiedEmail(), user.getDisplayName(), false));
        log.info("Password changed for user {}", user.getId());
        return PasswordChangeResult.CHANGED;
    }

    /**
     * Replaces the password with the hash of a fresh random secret nobody knows: a compromised password stops
     * working, and the user can get back in only through a reset link. Sessions are not touched here.
     */
    @Transactional
    public void invalidatePassword(String login, String actor) {
        SekankoUser user = userRepo.findByLogin(login).orElse(null);
        if (user == null || !user.hasLocalPassword()) {
            return;
        }
        user.setPassword(passwordEncoder.encode(SecureTokens.newToken()));
        eventPublisher.publishEvent(new PasswordInvalidatedEvent(user.getLogin(), actor));
        log.info("Password of user {} invalidated by an administrator", user.getId());
    }
}
