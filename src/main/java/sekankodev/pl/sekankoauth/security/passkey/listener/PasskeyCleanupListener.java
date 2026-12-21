package sekankodev.pl.sekankoauth.security.passkey.listener;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import sekankodev.pl.sekankoauth.role.RoleRevokedEvent;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;

/**
 * Removes the passkeys of an account that no longer needs them. They refer to the login, not to the user row, so
 * the database does not cascade to them (like sessions and consents, see
 * {@link sekankodev.pl.sekankoauth.security.session.listener.AccessRevocationListener}).
 * <ul>
 *     <li>a deleted account: otherwise a new account registered with the same login would inherit them,</li>
 *     <li>an account that lost the admin role: passkeys are for the admin panel only.</li>
 * </ul>
 * Runs in the transaction of the change, just before its commit: both go together or not at all.
 */
@Component
@RequiredArgsConstructor
public class PasskeyCleanupListener {
    private final PasskeyService passkeyService;

    @Value("${sekanko.admin.role}")
    private String adminRole;

    @TransactionalEventListener(phase = TransactionPhase.BEFORE_COMMIT)
    public void onAccountDeleted(AccountDeletedEvent event) {
        passkeyService.deleteAll(event.login());
    }

    @TransactionalEventListener(phase = TransactionPhase.BEFORE_COMMIT)
    public void onRoleRevoked(RoleRevokedEvent event) {
        if (adminRole.equals(event.role())) {
            passkeyService.deleteAll(event.login());
        }
    }
}
