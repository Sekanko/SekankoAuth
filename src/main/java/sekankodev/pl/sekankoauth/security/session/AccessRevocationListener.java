package sekankodev.pl.sekankoauth.security.session;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.AuthenticatedPrincipal;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import sekankodev.pl.sekankoauth.user.event.AccountBlockedEvent;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.event.CredentialsChangedEvent;

import java.security.Principal;
import java.util.Objects;

/**
 * Cuts off access after a password change, blocking or deletion of an account: expires its HTTP sessions
 * (enforced by the ConcurrentSessionFilter of both security filter chains) and removes its rows from
 * oauth2_authorization, so client applications can no longer refresh their tokens. Access tokens already issued
 * stay valid until they expire (JWT, checked without the database).
 * <p>
 * Runs after the commit, so nothing is revoked for a change that was rolled back. Sessions are kept in memory
 * ({@link SessionRegistry}), so with more than one instance only the sessions of this instance are expired.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AccessRevocationListener {
    private final SessionRegistry sessionRegistry;
    private final JdbcTemplate jdbcTemplate;

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onCredentialsChanged(CredentialsChangedEvent event) {
        revoke(event.login(), currentSessionId());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAccountBlocked(AccountBlockedEvent event) {
        revoke(event.login(), null);
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAccountDeleted(AccountDeletedEvent event) {
        revoke(event.login(), null);
        jdbcTemplate.update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", event.login());
    }

    /**
     * @param keepSessionId the session that made the change, not expired; {@code null} expires all
     */
    private void revoke(String login, String keepSessionId) {
        int sessions = 0;
        for (Object principal : sessionRegistry.getAllPrincipals()) {
            if (!login.equals(name(principal))) {
                continue;
            }
            for (SessionInformation session : sessionRegistry.getAllSessions(principal, false)) {
                if (!session.getSessionId().equals(keepSessionId)) {
                    session.expireNow();
                    sessions++;
                }
            }
        }
        int authorizations = jdbcTemplate.update("DELETE FROM oauth2_authorization WHERE principal_name = ?", login);
        log.info("Access of '{}' revoked: {} sessions expired, {} authorizations removed", login, sessions, authorizations);
    }

    /**
     * Form logins register a {@link UserDetails}, Discord logins an OAuth2User (an {@link AuthenticatedPrincipal});
     * both are named after the local login.
     */
    private static String name(Object principal) {
        return switch (principal) {
            case UserDetails user -> user.getUsername();
            case AuthenticatedPrincipal p -> p.getName();
            case Principal p -> p.getName();
            default -> Objects.toString(principal);
        };
    }

    private static String currentSessionId() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        return attributes != null ? attributes.getSessionId() : null;
    }
}
