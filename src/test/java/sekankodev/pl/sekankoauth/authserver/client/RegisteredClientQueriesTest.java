package sekankodev.pl.sekankoauth.authserver.client;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

/**
 * One public method, so the tests are flat.
 */
@ExtendWith(MockitoExtension.class)
class RegisteredClientQueriesTest {
    @Mock
    private JdbcTemplate jdbcTemplate;
    @Mock
    private RegisteredClientRepository clientRepository;

    @InjectMocks
    private RegisteredClientQueries queries;

    private static RegisteredClient client(String clientId) {
        return RegisteredClient.withId(clientId + "-id").clientId(clientId)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .redirectUri("https://app.example.com/cb")
                .build();
    }

    @Test
    void loadsEveryListedClientInTheOrderOfTheQuery() {
        when(jdbcTemplate.queryForList(contains("ORDER BY client_name"), eq(String.class))).thenReturn(List.of("b-app", "a-app"));
        RegisteredClient b = client("b-app");
        RegisteredClient a = client("a-app");
        when(clientRepository.findByClientId("b-app")).thenReturn(b);
        when(clientRepository.findByClientId("a-app")).thenReturn(a);

        assertThat(queries.findAll()).containsExactly(b, a);
    }

    @Test
    void skipsClientRemovedInTheMeantime() {
        when(jdbcTemplate.queryForList(contains("oauth2_registered_client"), eq(String.class))).thenReturn(List.of("gone"));
        when(clientRepository.findByClientId("gone")).thenReturn(null);

        assertThat(queries.findAll()).isEmpty();
    }
}
