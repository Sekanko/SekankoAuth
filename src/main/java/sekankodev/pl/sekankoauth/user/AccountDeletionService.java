package sekankodev.pl.sekankoauth.user;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;

/**
 * Deleting the account from the account page (GDPR right to erasure). The user row is deleted; roles, e-mail
 * verification and password reset tokens go with it (database cascade). Sessions, client authorizations and consents
 * are removed after the commit ({@link AccountDeletedEvent}).
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AccountDeletionService {
    public enum DeletionResult { DELETED, WRONG_PASSWORD, WRONG_CONFIRMATION, NOT_FOUND }

    /**
     * Typed by accounts without a password (created by a Discord login) to confirm; their technical login
     * ({@code discord_<id>}) is not something the user knows.
     */
    public static final String CONFIRMATION_PHRASE = "USUŃ";

    private final SekankoUserRepository userRepo;
    private final PasswordEncoder passwordEncoder;
    private final ApplicationEventPublisher eventPublisher;

    /**
     * @param password     required for accounts with a password
     * @param confirmation required for accounts without one: {@link #CONFIRMATION_PHRASE}
     */
    @Transactional
    public DeletionResult deleteAccount(String login, String password, String confirmation) {
        SekankoUser user = userRepo.findByLogin(login).orElse(null);
        if (user == null) {
            return DeletionResult.NOT_FOUND;
        }
        if (user.hasLocalPassword()) {
            if (password == null || !passwordEncoder.matches(password, user.getPassword())) {
                return DeletionResult.WRONG_PASSWORD;
            }
        } else if (!CONFIRMATION_PHRASE.equals(StringUtils.strip(confirmation))) {
            return DeletionResult.WRONG_CONFIRMATION;
        }

        userRepo.delete(user);
        eventPublisher.publishEvent(new AccountDeletedEvent(user.getLogin(), user.verifiedEmail(), user.getDisplayName()));
        log.info("Account {} deleted by its owner", user.getId());
        return DeletionResult.DELETED;
    }
}
