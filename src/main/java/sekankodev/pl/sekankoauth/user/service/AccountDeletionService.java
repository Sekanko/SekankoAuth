package sekankodev.pl.sekankoauth.user.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

/**
 * Deleting an account (GDPR right to erasure): by its owner from the account page, or by an administrator
 * ({@link sekankodev.pl.sekankoauth.admin.service.AdminUserService#delete}). Both go through {@link #delete}: the user row is
 * deleted; roles, e-mail verification and password reset tokens go with it (database cascade). Passkeys and the
 * notifications of client applications are written in the same transaction, sessions, client authorizations and
 * consents are removed after the commit, the owner is told by e-mail ({@link AccountDeletedEvent}).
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

        delete(user, null, null);
        return DeletionResult.DELETED;
    }

    /**
     * Deletes the account without any check; joins the transaction of the caller (the event listeners that run before
     * the commit need one).
     *
     * @param adminLogin the administrator who deletes it, {@code null} when it is the owner
     * @param reason     given by the administrator, may be {@code null}
     */
    @Transactional
    public void delete(SekankoUser user, String adminLogin, String reason) {
        userRepo.delete(user);
        eventPublisher.publishEvent(new AccountDeletedEvent(user.getId(), user.getLogin(), user.verifiedEmail(),
                user.getDisplayName(), adminLogin, reason));
        // id and login in the server log: after restoring a backup, deletions made since the dump are repeated from it
        if (adminLogin == null) {
            log.info("Account {} '{}' deleted by its owner", user.getId(), user.getLogin());
        } else {
            log.info("Account {} '{}' deleted by '{}'", user.getId(), user.getLogin(), adminLogin);
        }
    }
}
