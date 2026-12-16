package sekankodev.pl.sekankoauth.security.session.listener;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import sekankodev.pl.sekankoauth.role.RoleRevokedEvent;
import sekankodev.pl.sekankoauth.security.session.service.AccessRevoker;
import sekankodev.pl.sekankoauth.user.event.AccountBlockedEvent;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.event.CredentialsChangedEvent;

/**
 * Cuts off access ({@link AccessRevoker}) after a password change, blocking or deletion of an account, and ends the
 * sessions of an account that lost a role (the authorities of a session are read once, at login).
 * <p>
 * Runs after the commit, so nothing is revoked for a change that was rolled back.
 */
@Component
@RequiredArgsConstructor
public class AccessRevocationListener {
    private final AccessRevoker accessRevoker;

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onCredentialsChanged(CredentialsChangedEvent event) {
        accessRevoker.revoke(event.login(), AccessRevoker.currentSessionId());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAccountBlocked(AccountBlockedEvent event) {
        accessRevoker.revoke(event.login(), null);
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAccountDeleted(AccountDeletedEvent event) {
        accessRevoker.revoke(event.login(), null);
        accessRevoker.deleteConsents(event.login());
    }

    /**
     * Authorizations stay: the next token refresh reads the roles again. The session of the request is kept, so an
     * administrator who changes their own roles is not logged out.
     */
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onRoleRevoked(RoleRevokedEvent event) {
        accessRevoker.expireSessions(event.login(), AccessRevoker.currentSessionId());
    }
}
