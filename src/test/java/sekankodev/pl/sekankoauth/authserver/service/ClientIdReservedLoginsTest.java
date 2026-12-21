package sekankodev.pl.sekankoauth.authserver.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ClientIdReservedLoginsTest {
    private static final RegisteredClient CLIENT = RegisteredClient.withId("1")
            .clientId("sekanko-hub")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
            .build();

    @Mock
    private RegisteredClientRepository clientRepository;

    @InjectMocks
    private ClientIdReservedLogins reservedLogins;

    @Test
    void loginEqualToClientIdIsReserved() {
        when(clientRepository.findByClientId("sekanko-hub")).thenReturn(CLIENT);

        assertThat(reservedLogins.isReserved("sekanko-hub")).isTrue();
    }

    @Test
    void differentLetterCaseIsReservedToo() {
        when(clientRepository.findByClientId("Sekanko-Hub")).thenReturn(null);
        when(clientRepository.findByClientId("sekanko-hub")).thenReturn(CLIENT);

        assertThat(reservedLogins.isReserved("Sekanko-Hub")).isTrue();
    }

    @Test
    void otherLoginIsNotReserved() {
        assertThat(reservedLogins.isReserved("johnny")).isFalse();
    }
}
