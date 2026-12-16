package sekankodev.pl.sekankoauth.account;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.account.ConnectedApps.ConnectedApp;
import sekankodev.pl.sekankoauth.authserver.model.ClientAccess;
import sekankodev.pl.sekankoauth.authserver.repository.ClientAccessQueries;
import sekankodev.pl.sekankoauth.authserver.controller.ScopeDescriptions;
import sekankodev.pl.sekankoauth.authserver.controller.ScopeDescriptions.ScopeView;

import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ConnectedAppsTest {
    @Mock
    private ClientAccessQueries clientAccessQueries;
    @Mock
    private ScopeDescriptions scopeDescriptions;

    @InjectMocks
    private ConnectedApps connectedApps;

    @Nested
    class ForLogin {

        @Test
        void listsAppsWithScopesAndNewestAuthorization() {
            ReflectionTestUtils.setField(connectedApps, "timeZone", ZoneId.of("UTC"));
            ClientAccess access = new ClientAccess("hub", "Hub", Set.of("profile"), List.of(
                    new ClientAccess.Grant("authorization_code", Set.of("openid"), Instant.parse("2026-01-01T10:00:00Z"), null),
                    new ClientAccess.Grant("authorization_code", Set.of("hub.read"), Instant.parse("2026-02-03T11:30:00Z"), null)));
            when(clientAccessQueries.findByPrincipal("johnny")).thenReturn(List.of(access));
            List<ScopeView> described = List.of(new ScopeView("profile", "Profil"));
            when(scopeDescriptions.describe(Set.of("profile", "openid", "hub.read"), Locale.ROOT)).thenReturn(described);

            assertThat(connectedApps.forLogin("johnny", Locale.ROOT))
                    .containsExactly(new ConnectedApp("hub", "Hub", described, "03.02.2026 11:30"));
        }

        @Test
        void showsConsentOnlyAppWithoutDate() {
            when(clientAccessQueries.findByPrincipal("johnny"))
                    .thenReturn(List.of(new ClientAccess("hub", "Hub", Set.of("profile"), List.of())));

            assertThat(connectedApps.forLogin("johnny", Locale.ROOT))
                    .singleElement().hasFieldOrPropertyWithValue("lastAuthorized", null);
        }
    }
}
