package sekankodev.pl.sekankoauth.authserver.client;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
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
}
