package sekankodev.pl.sekankoauth.web;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.web.server.ResponseStatusException;
import sekankodev.pl.sekankoauth.authserver.ScopeDescriptions;
import sekankodev.pl.sekankoauth.authserver.ScopeDescriptions.ScopeView;
import sekankodev.pl.sekankoauth.user.UserQueryService;
import sekankodev.pl.sekankoauth.user.dto.AccountSummary;

import java.util.List;
import java.util.Locale;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ConsentViewControllerTest {
    private static final Authentication JOHNNY = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of());
    private static final RegisteredClient HUB = RegisteredClient.withId("id-1")
            .clientId("hub")
            .clientName("Sekanko Hub")
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("http://127.0.0.1:3000/callback")
            .build();

    @Mock
    private RegisteredClientRepository clientRepository;
    @Mock
    private OAuth2AuthorizationConsentService consentService;
    @Mock
    private AuthorizationServerSettings authorizationServerSettings;
    @Mock
    private UserQueryService userQueryService;
    @Mock
    private ScopeDescriptions scopeDescriptions;
    @InjectMocks
    private ConsentViewController controller;

    private final ExtendedModelMap model = new ExtendedModelMap();

    @Nested
    class Consent {

        @Test
        void splitsRequestedScopesIntoNewAndPreviouslyApprovedAndHidesOpenid() {
            when(clientRepository.findByClientId("hub")).thenReturn(HUB);
            when(consentService.findById("id-1", "johnny"))
                    .thenReturn(OAuth2AuthorizationConsent.withId("id-1", "johnny").scope("profile").build());
            when(userQueryService.getAccountSummary("johnny")).thenReturn(AccountSummary.unknown("Johnny"));
            when(authorizationServerSettings.getAuthorizationEndpoint()).thenReturn("/oauth2/authorize");
            List<ScopeView> fresh = List.of(new ScopeView("email", "E-mail"), new ScopeView("hub.read", "hub.read"));
            List<ScopeView> approved = List.of(new ScopeView("profile", "Profil"));
            when(scopeDescriptions.describe(Set.of("email", "hub.read"), Locale.ROOT)).thenReturn(fresh);
            when(scopeDescriptions.describe(Set.of("profile"), Locale.ROOT)).thenReturn(approved);

            String view = controller.consent(JOHNNY, "hub", "openid profile email hub.read", "xyz", Locale.ROOT, model);

            assertThat(view).isEqualTo("consent");
            assertThat(model)
                    .containsEntry("clientName", "Sekanko Hub")
                    .containsEntry("clientId", "hub")
                    .containsEntry("state", "xyz")
                    .containsEntry("displayName", "Johnny")
                    .containsEntry("authorizationEndpoint", "/oauth2/authorize")
                    .containsEntry("scopesToApprove", fresh)
                    .containsEntry("scopesApproved", approved);
        }

        @Test
        void treatsEverythingAsNewWithoutSavedConsent() {
            when(clientRepository.findByClientId("hub")).thenReturn(HUB);
            when(consentService.findById("id-1", "johnny")).thenReturn(null);
            when(userQueryService.getAccountSummary("johnny")).thenReturn(AccountSummary.unknown("Johnny"));
            when(authorizationServerSettings.getAuthorizationEndpoint()).thenReturn("/oauth2/authorize");

            controller.consent(JOHNNY, "hub", "profile", null, Locale.ROOT, model);

            org.mockito.Mockito.verify(scopeDescriptions).describe(Set.of("profile"), Locale.ROOT);
            org.mockito.Mockito.verify(scopeDescriptions).describe(Set.of(), Locale.ROOT);
        }

        @Test
        void rejectsUnknownClient() {
            when(clientRepository.findByClientId("ghost")).thenReturn(null);

            assertThatThrownBy(() -> controller.consent(JOHNNY, "ghost", "profile", null, Locale.ROOT, model))
                    .isInstanceOf(ResponseStatusException.class);
        }
    }
}
