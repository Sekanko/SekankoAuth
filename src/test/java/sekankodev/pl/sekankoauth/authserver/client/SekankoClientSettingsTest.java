package sekankodev.pl.sekankoauth.authserver.client;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import static org.assertj.core.api.Assertions.assertThat;

class SekankoClientSettingsTest {

    @Nested
    class NewClient {

        @Test
        void requiresPkceAndConsent() {
            ClientSettings settings = SekankoClientSettings.newClient().build();

            assertThat(settings.isRequireProofKey()).isTrue();
            assertThat(settings.isRequireAuthorizationConsent()).isTrue();
        }

        @Test
        void startsEnabledAndOpenToEveryone() {
            ClientSettings settings = SekankoClientSettings.newClient().build();

            assertThat(SekankoClientSettings.isDisabled(settings)).isFalse();
            assertThat(SekankoClientSettings.requiredRole(settings)).isNull();
        }
    }

    @Nested
    class RequiredRole {

        @Test
        void returnsConfiguredRole() {
            ClientSettings settings = SekankoClientSettings.newClient()
                    .setting(SekankoClientSettings.REQUIRED_ROLE, "ROLE_BETA").build();

            assertThat(SekankoClientSettings.requiredRole(settings)).isEqualTo("ROLE_BETA");
        }

        @Test
        void treatsBlankAsNoRestriction() {
            ClientSettings settings = SekankoClientSettings.newClient()
                    .setting(SekankoClientSettings.REQUIRED_ROLE, "  ").build();

            assertThat(SekankoClientSettings.requiredRole(settings)).isNull();
        }
    }

    @Nested
    class AccountDeletionNotificationUri {

        @Test
        void returnsConfiguredUri() {
            ClientSettings settings = SekankoClientSettings.newClient()
                    .setting(SekankoClientSettings.ACCOUNT_DELETION_NOTIFICATION_URI, "https://app.example.com/events").build();

            assertThat(SekankoClientSettings.accountDeletionNotificationUri(settings)).isEqualTo("https://app.example.com/events");
        }

        @Test
        void treatsMissingOrBlankAsNone() {
            assertThat(SekankoClientSettings.accountDeletionNotificationUri(SekankoClientSettings.newClient().build())).isNull();
            assertThat(SekankoClientSettings.accountDeletionNotificationUri(SekankoClientSettings.newClient()
                    .setting(SekankoClientSettings.ACCOUNT_DELETION_NOTIFICATION_URI, " ").build())).isNull();
        }
    }

    @Nested
    class IsDisabled {

        @Test
        void trueWhenFlagIsSet() {
            ClientSettings settings = SekankoClientSettings.newClient()
                    .setting(SekankoClientSettings.DISABLED, true).build();

            assertThat(SekankoClientSettings.isDisabled(settings)).isTrue();
        }

        @Test
        void falseWhenFlagIsFalse() {
            ClientSettings settings = SekankoClientSettings.newClient()
                    .setting(SekankoClientSettings.DISABLED, false).build();

            assertThat(SekankoClientSettings.isDisabled(settings)).isFalse();
        }
    }

    @Nested
    class NotificationUri {

        private RegisteredClient client(String notificationUri, boolean disabled) {
            ClientSettings.Builder settings = SekankoClientSettings.newClient().setting(SekankoClientSettings.DISABLED, disabled);
            if (notificationUri != null) {
                settings.setting(SekankoClientSettings.ACCOUNT_DELETION_NOTIFICATION_URI, notificationUri);
            }
            return RegisteredClient.withId("1").clientId("app")
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                    .redirectUri("https://app.example.com/cb")
                    .clientSettings(settings.build())
                    .build();
        }

        @Test
        void isTheUriOfAnEnabledClient() {
            assertThat(SekankoClientSettings.notificationUri(client("https://app.example.com/events", false)))
                    .isEqualTo("https://app.example.com/events");
        }

        @Test
        void isNullForMissingDisabledOrUnconfiguredClient() {
            assertThat(SekankoClientSettings.notificationUri(null)).isNull();
            assertThat(SekankoClientSettings.notificationUri(client("https://app.example.com/events", true))).isNull();
            assertThat(SekankoClientSettings.notificationUri(client(null, false))).isNull();
        }
    }
}
