package sekankodev.pl.sekankoauth.authserver.service;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import sekankodev.pl.sekankoauth.authserver.event.ClientAccessRevokedEvent;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ClientAccessServiceTest {
    private static final RegisteredClient HUB = RegisteredClient.withId("id-1")
            .clientId("hub")
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("http://127.0.0.1:3000/callback")
            .build();

    @Mock
    private JdbcTemplate jdbcTemplate;
    @Mock
    private RegisteredClientRepository clientRepository;
    @Mock
    private OAuth2AuthorizationConsentService consentService;
    @Mock
    private ApplicationEventPublisher eventPublisher;
    @InjectMocks
    private ClientAccessService service;

    @Nested
    class Revoke {

        @Test
        void deletesAuthorizationsAndConsentAndPublishesEvent() {
            when(clientRepository.findByClientId("hub")).thenReturn(HUB);
            OAuth2AuthorizationConsent consent = OAuth2AuthorizationConsent.withId("id-1", "johnny").scope("profile").build();
            when(consentService.findById("id-1", "johnny")).thenReturn(consent);

            assertThat(service.revoke("johnny", "hub")).isTrue();

            verify(jdbcTemplate).update(
                    "DELETE FROM oauth2_authorization WHERE principal_name = ? AND registered_client_id = ?", "johnny", "id-1");
            verify(consentService).remove(consent);
            verify(eventPublisher).publishEvent(new ClientAccessRevokedEvent("johnny", "hub", "johnny"));
        }

        @Test
        void succeedsWithoutSavedConsent() {
            when(clientRepository.findByClientId("hub")).thenReturn(HUB);
            when(consentService.findById("id-1", "johnny")).thenReturn(null);

            assertThat(service.revoke("johnny", "hub")).isTrue();

            verify(consentService, never()).remove(org.mockito.ArgumentMatchers.any());
        }

        @Test
        void returnsFalseForUnknownClientAndTouchesNothing() {
            when(clientRepository.findByClientId("ghost")).thenReturn(null);

            assertThat(service.revoke("johnny", "ghost")).isFalse();

            verifyNoInteractions(jdbcTemplate, consentService, eventPublisher);
        }
    }
}
