package sekankodev.pl.sekankoauth.audit.listener;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import sekankodev.pl.sekankoauth.announcement.AnnouncementQueuedEvent;
import sekankodev.pl.sekankoauth.audit.model.SecurityEventType;
import sekankodev.pl.sekankoauth.audit.service.SecurityEventService;
import sekankodev.pl.sekankoauth.authserver.client.OAuthClientChangedEvent;
import sekankodev.pl.sekankoauth.authserver.event.ClientAccessRevokedEvent;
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

import java.util.UUID;

import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class SecurityEventListenerTest {
    @Mock
    private SecurityEventService events;

    @InjectMocks
    private SecurityEventListener listener;

    @Nested
    class OnCredentialsChanged {

        @Test
        void recordsPasswordChange() {
            listener.onCredentialsChanged(new CredentialsChangedEvent("johnny", "j@x.pl", "Johnny", false));

            verify(events).record(SecurityEventType.PASSWORD_CHANGED, "johnny", null);
        }

        @Test
        void recordsPasswordReset() {
            listener.onCredentialsChanged(new CredentialsChangedEvent("johnny", "j@x.pl", "Johnny", true));

            verify(events).record(SecurityEventType.PASSWORD_RESET, "johnny", null);
        }
    }

    @Nested
    class OnPasswordInvalidated {

        @Test
        void recordsTheAdministratorAsActor() {
            listener.onPasswordInvalidated(new PasswordInvalidatedEvent("johnny", "root"));

            verify(events).record(SecurityEventType.PASSWORD_INVALIDATED, "johnny", "root", "forced password reset");
        }
    }

    @Nested
    class OnEmailChangeRequested {

        @Test
        void recordsMaskedNewAddress() {
            listener.onEmailChangeRequested(new EmailChangeRequestedEvent("johnny", "new@example.com"));

            verify(events).record(SecurityEventType.EMAIL_CHANGE_REQUESTED, "johnny", "new: n***@example.com");
        }
    }

    @Nested
    class OnEmailChanged {

        @Test
        void recordsMaskedAddresses() {
            listener.onEmailChanged(new EmailChangedEvent("johnny", "Johnny", "old@example.com", "new@example.com"));

            verify(events).record(SecurityEventType.EMAIL_CHANGED, "johnny",
                    "old: o***@example.com, new: n***@example.com");
        }
    }

    @Nested
    class OnDiscordLinked {

        @Test
        void recordsLink() {
            listener.onDiscordLinked(new DiscordLinkedEvent("johnny", null, "Johnny"));

            verify(events).record(SecurityEventType.DISCORD_LINKED, "johnny", null);
        }
    }

    @Nested
    class OnDiscordUnlinked {

        @Test
        void recordsUnlink() {
            listener.onDiscordUnlinked(new DiscordUnlinkedEvent("johnny", null, "Johnny"));

            verify(events).record(SecurityEventType.DISCORD_UNLINKED, "johnny", null);
        }
    }

    @Nested
    class OnAccountBlocked {

        @Test
        void recordsAdminAndReason() {
            listener.onAccountBlocked(new AccountBlockedEvent("johnny", null, "Johnny", "spam", "root"));

            verify(events).record(SecurityEventType.ACCOUNT_BLOCKED, "johnny", "root", "reason: spam");
        }
    }

    @Nested
    class OnAccountUnblocked {

        @Test
        void recordsAdmin() {
            listener.onAccountUnblocked(new AccountUnblockedEvent("johnny", "root"));

            verify(events).record(SecurityEventType.ACCOUNT_UNBLOCKED, "johnny", "root", null);
        }
    }

    @Nested
    class OnAccountDeleted {

        @Test
        void recordsDeletion() {
            listener.onAccountDeleted(new AccountDeletedEvent(UUID.randomUUID(), "johnny", null, "Johnny", null, null));

            verify(events).record(SecurityEventType.ACCOUNT_DELETED, "johnny", null, null);
        }

        @Test
        void recordsDeletionByAdministratorAsActorWithReason() {
            listener.onAccountDeleted(new AccountDeletedEvent(UUID.randomUUID(), "johnny", null, "Johnny", "boss", "spam"));

            verify(events).record(SecurityEventType.ACCOUNT_DELETED, "johnny", "boss", "by administrator, reason: spam");
        }

        @Test
        void recordsDeletionByAdministratorWithoutReason() {
            listener.onAccountDeleted(new AccountDeletedEvent(UUID.randomUUID(), "johnny", null, "Johnny", "boss", null));

            verify(events).record(SecurityEventType.ACCOUNT_DELETED, "johnny", "boss", "by administrator");
        }
    }

    @Nested
    class OnRoleGranted {

        @Test
        void recordsRoleAndAdmin() {
            listener.onRoleGranted(new RoleGrantedEvent("johnny", "ROLE_EDITOR", "root"));

            verify(events).record(SecurityEventType.ROLE_GRANTED, "johnny", "root", "ROLE_EDITOR");
        }
    }

    @Nested
    class OnRoleRevoked {

        @Test
        void recordsRoleAndAdmin() {
            listener.onRoleRevoked(new RoleRevokedEvent("johnny", "ROLE_EDITOR", "root"));

            verify(events).record(SecurityEventType.ROLE_REVOKED, "johnny", "root", "ROLE_EDITOR");
        }
    }

    @Nested
    class OnTermsAccepted {

        @Test
        void recordsVersion() {
            listener.onTermsAccepted(new TermsAcceptedEvent("johnny", "2026-12-15"));

            verify(events).record(SecurityEventType.TERMS_ACCEPTED, "johnny", "version 2026-12-15");
        }
    }

    @Nested
    class OnClientAccessRevoked {

        @Test
        void recordsClientAndActor() {
            listener.onClientAccessRevoked(new ClientAccessRevokedEvent("johnny", "hub", "johnny"));

            verify(events).record(SecurityEventType.CLIENT_ACCESS_REVOKED, "johnny", "johnny", "client hub");
        }
    }

    @Nested
    class OnSessionsRevoked {

        @Test
        void recordsScopeAndActor() {
            listener.onSessionsRevoked(new SessionsRevokedEvent("johnny", "everywhere", "root"));

            verify(events).record(SecurityEventType.SESSIONS_REVOKED, "johnny", "root", "everywhere");
        }
    }

    @Nested
    class OnOAuthClientChanged {

        @Test
        void recordsChangeForTheAdministrator() {
            listener.onOAuthClientChanged(new OAuthClientChangedEvent("my-app", "updated", "root"));

            verify(events).record(SecurityEventType.ADMIN_CLIENT_CHANGED, "root", "my-app: updated");
        }
    }

    @Nested
    class OnAnnouncementQueued {

        @Test
        void recordsMessageForTheAdministrator() {
            UUID id = UUID.randomUUID();

            listener.onAnnouncementQueued(new AnnouncementQueuedEvent(id, "Koniec Serwisu", 42, "root"));

            verify(events).record(SecurityEventType.ANNOUNCEMENT_SENT, "root", id + " to 42 accounts: Koniec Serwisu");
        }
    }

    @Nested
    class OnPasskeyRegistered {

        @Test
        void recordsLabel() {
            listener.onPasskeyRegistered(new PasskeyRegisteredEvent("johnny", "Telefon", "j@x.pl", "Johnny"));

            verify(events).record(SecurityEventType.PASSKEY_REGISTERED, "johnny", "label: Telefon");
        }
    }

    @Nested
    class OnPasskeyRemoved {

        @Test
        void recordsLabel() {
            listener.onPasskeyRemoved(new PasskeyRemovedEvent("johnny", "Telefon", "j@x.pl", "Johnny"));

            verify(events).record(SecurityEventType.PASSKEY_REMOVED, "johnny", "label: Telefon");
        }
    }

    @Nested
    class OnPersonalDataExported {

        @Test
        void recordsExport() {
            listener.onPersonalDataExported(new PersonalDataExportedEvent("johnny"));

            verify(events).record(SecurityEventType.DATA_EXPORTED, "johnny", null);
        }
    }
}
