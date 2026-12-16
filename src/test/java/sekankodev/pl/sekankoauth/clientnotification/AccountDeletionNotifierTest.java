package sekankodev.pl.sekankoauth.clientnotification;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import sekankodev.pl.sekankoauth.authserver.client.RegisteredClientQueries;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AccountDeletionNotifierTest {
    private static final UUID USER_ID = UUID.randomUUID();

    @Mock
    private RegisteredClientQueries clientQueries;
    @Mock
    private ClientNotificationRepository notificationRepo;

    @InjectMocks
    private AccountDeletionNotifier notifier;

    static RegisteredClient client(String clientId, String notificationUri, boolean disabled) {
        ClientSettings.Builder settings = SekankoClientSettings.newClient().setting(SekankoClientSettings.DISABLED, disabled);
        if (notificationUri != null) {
            settings.setting(SekankoClientSettings.ACCOUNT_DELETION_NOTIFICATION_URI, notificationUri);
        }
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientId)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .redirectUri("https://app.example.com/cb")
                .clientSettings(settings.build())
                .build();
    }

    @Nested
    class OnAccountDeleted {

        @SuppressWarnings("unchecked")
        @Test
        void queuesOneDueNotificationPerEnabledClientWithUri() {
            when(clientQueries.findAll()).thenReturn(List.of(
                    client("hoi4dle", "https://hoidle.example.com/events", false),
                    client("silent", null, false),
                    client("off", "https://off.example.com/events", true)));

            notifier.onAccountDeleted(new AccountDeletedEvent(USER_ID, "johnny", "j@x.pl", "Johnny", null, null));

            ArgumentCaptor<List<ClientNotification>> saved = ArgumentCaptor.forClass(List.class);
            verify(notificationRepo).saveAll(saved.capture());
            assertThat(saved.getValue()).singleElement().satisfies(notification -> {
                assertThat(notification.getClientId()).isEqualTo("hoi4dle");
                assertThat(notification.getSubject()).isEqualTo(USER_ID);
                assertThat(notification.getAttempts()).isZero();
                assertThat(notification.getCreatedAt()).isNotNull();
                assertThat(notification.getNextAttemptAt()).isEqualTo(notification.getCreatedAt());
                assertThat(notification.getLastError()).isNull();
            });
        }

        @Test
        void queuesNothingWithoutNotifiedClients() {
            when(clientQueries.findAll()).thenReturn(List.of());

            notifier.onAccountDeleted(new AccountDeletedEvent(USER_ID, "johnny", null, "Johnny", null, null));

            verify(notificationRepo).saveAll(List.of());
        }
    }
}
