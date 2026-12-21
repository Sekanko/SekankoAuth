package sekankodev.pl.sekankoauth.audit.listener;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import sekankodev.pl.sekankoauth.announcement.AnnouncementQueuedEvent;
import sekankodev.pl.sekankoauth.audit.model.SecurityEventType;
import sekankodev.pl.sekankoauth.audit.service.SecurityEventService;
import sekankodev.pl.sekankoauth.authserver.client.OAuthClientChangedEvent;
import sekankodev.pl.sekankoauth.authserver.event.ClientAccessRevokedEvent;
import sekankodev.pl.sekankoauth.common.util.EmailMasker;
import sekankodev.pl.sekankoauth.discord.event.DiscordLinkedEvent;
import sekankodev.pl.sekankoauth.discord.event.DiscordUnlinkedEvent;
import sekankodev.pl.sekankoauth.legal.TermsAcceptedEvent;
import sekankodev.pl.sekankoauth.role.RoleGrantedEvent;
import sekankodev.pl.sekankoauth.role.RoleRevokedEvent;
import sekankodev.pl.sekankoauth.security.passkey.event.PasskeyRegisteredEvent;
import sekankodev.pl.sekankoauth.security.passkey.event.PasskeyRemovedEvent;
import sekankodev.pl.sekankoauth.security.session.event.SessionsRevokedEvent;
import sekankodev.pl.sekankoauth.user.event.AccountBlockedEvent;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.event.AccountUnblockedEvent;
import sekankodev.pl.sekankoauth.user.event.CredentialsChangedEvent;
import sekankodev.pl.sekankoauth.user.event.EmailChangeRequestedEvent;
import sekankodev.pl.sekankoauth.user.event.EmailChangedEvent;
import sekankodev.pl.sekankoauth.user.event.PasswordInvalidatedEvent;
import sekankodev.pl.sekankoauth.user.event.PersonalDataExportedEvent;

/**
 * Turns domain events of the user package into security events. Runs after the commit, so a rolled back change
 * is not logged. E-mail addresses are masked in the details. The administrator (or other actor) goes to the
 * {@code actor} column, not to the details.
 * <p>
 * Events published outside a transaction (sessions, OAuth clients, data export, passkeys) are recorded at once
 * ({@code fallbackExecution}); without it they would be dropped.
 */
@Component
@RequiredArgsConstructor
public class SecurityEventListener {
    private final SecurityEventService events;

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onCredentialsChanged(CredentialsChangedEvent event) {
        events.record(event.viaReset() ? SecurityEventType.PASSWORD_RESET : SecurityEventType.PASSWORD_CHANGED,
                event.login(), null);
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onPasswordInvalidated(PasswordInvalidatedEvent event) {
        events.record(SecurityEventType.PASSWORD_INVALIDATED, event.login(), event.actor(), "forced password reset");
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onEmailChangeRequested(EmailChangeRequestedEvent event) {
        events.record(SecurityEventType.EMAIL_CHANGE_REQUESTED, event.login(),
                "new: " + EmailMasker.mask(event.newEmail()));
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onEmailChanged(EmailChangedEvent event) {
        events.record(SecurityEventType.EMAIL_CHANGED, event.login(),
                "old: " + EmailMasker.mask(event.oldEmail()) + ", new: " + EmailMasker.mask(event.newEmail()));
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onDiscordLinked(DiscordLinkedEvent event) {
        events.record(SecurityEventType.DISCORD_LINKED, event.login(), null);
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onDiscordUnlinked(DiscordUnlinkedEvent event) {
        events.record(SecurityEventType.DISCORD_UNLINKED, event.login(), null);
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAccountBlocked(AccountBlockedEvent event) {
        events.record(SecurityEventType.ACCOUNT_BLOCKED, event.login(), event.adminLogin(), "reason: " + event.reason());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAccountUnblocked(AccountUnblockedEvent event) {
        events.record(SecurityEventType.ACCOUNT_UNBLOCKED, event.login(), event.adminLogin(), null);
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAccountDeleted(AccountDeletedEvent event) {
        String details = event.adminLogin() == null ? null
                : "by administrator" + (event.reason() == null ? "" : ", reason: " + event.reason());
        events.record(SecurityEventType.ACCOUNT_DELETED, event.login(), event.adminLogin(), details);
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onRoleGranted(RoleGrantedEvent event) {
        events.record(SecurityEventType.ROLE_GRANTED, event.login(), event.adminLogin(), event.role());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onRoleRevoked(RoleRevokedEvent event) {
        events.record(SecurityEventType.ROLE_REVOKED, event.login(), event.adminLogin(), event.role());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onTermsAccepted(TermsAcceptedEvent event) {
        events.record(SecurityEventType.TERMS_ACCEPTED, event.login(), "version " + event.version());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onClientAccessRevoked(ClientAccessRevokedEvent event) {
        events.record(SecurityEventType.CLIENT_ACCESS_REVOKED, event.login(), event.actor(), "client " + event.clientId());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onSessionsRevoked(SessionsRevokedEvent event) {
        events.record(SecurityEventType.SESSIONS_REVOKED, event.login(), event.actor(), event.scope());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onOAuthClientChanged(OAuthClientChangedEvent event) {
        events.record(SecurityEventType.ADMIN_CLIENT_CHANGED, event.actor(), event.clientId() + ": " + event.change());
    }

    /**
     * Recorded under the administrator, like a change of an OAuth client (the message has no target account).
     */
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAnnouncementQueued(AnnouncementQueuedEvent event) {
        events.record(SecurityEventType.ANNOUNCEMENT_SENT, event.actor(),
                event.announcementId() + " to " + event.recipientCount() + " accounts: " + event.subject());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onPasskeyRegistered(PasskeyRegisteredEvent event) {
        events.record(SecurityEventType.PASSKEY_REGISTERED, event.login(), "label: " + event.label());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onPasskeyRemoved(PasskeyRemovedEvent event) {
        events.record(SecurityEventType.PASSKEY_REMOVED, event.login(), "label: " + event.label());
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onPersonalDataExported(PersonalDataExportedEvent event) {
        events.record(SecurityEventType.DATA_EXPORTED, event.login(), null);
    }
}
