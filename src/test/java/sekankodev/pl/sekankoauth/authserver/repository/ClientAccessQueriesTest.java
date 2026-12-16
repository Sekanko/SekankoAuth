package sekankodev.pl.sekankoauth.authserver.repository;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentMatchers;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import sekankodev.pl.sekankoauth.authserver.model.ClientAccess;
import sekankodev.pl.sekankoauth.authserver.repository.ClientAccessQueries.AuthorizationRow;
import sekankodev.pl.sekankoauth.authserver.repository.ClientAccessQueries.ConsentRow;

import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ClientAccessQueriesTest {
    private static final Instant ISSUED = Instant.parse("2026-12-01T10:00:00Z");
    private static final Instant EXPIRES = Instant.parse("2026-12-31T10:00:00Z");

    @Mock
    private JdbcTemplate jdbcTemplate;

    @InjectMocks
    private ClientAccessQueries queries;

    private void givenConsents(ConsentRow... rows) {
        when(jdbcTemplate.query(contains("oauth2_authorization_consent"), ArgumentMatchers.<RowMapper<ConsentRow>>any(), eq("johnny")))
                .thenReturn(List.of(rows));
    }

    private void givenAuthorizations(AuthorizationRow... rows) {
        when(jdbcTemplate.query(contains("FROM oauth2_authorization a"), ArgumentMatchers.<RowMapper<AuthorizationRow>>any(), eq("johnny")))
                .thenReturn(List.of(rows));
    }

    private static ClientAccess.Grant grant(String type) {
        return new ClientAccess.Grant(type, Set.of("openid"), ISSUED, EXPIRES);
    }

    @Nested
    class FindByPrincipal {

        @Test
        void isEmptyWithoutConsentsAndAuthorizations() {
            givenConsents();
            givenAuthorizations();

            assertThat(queries.findByPrincipal("johnny")).isEmpty();
        }

        @Test
        void groupsConsentAndAuthorizationsOfOneClient() {
            givenConsents(new ConsentRow("id-1", "hub", "Sekanko Hub", Set.of("openid", "profile")));
            givenAuthorizations(
                    new AuthorizationRow("id-1", "hub", "Sekanko Hub", grant("authorization_code")),
                    new AuthorizationRow("id-1", "hub", "Sekanko Hub", grant("refresh_token")));

            List<ClientAccess> result = queries.findByPrincipal("johnny");

            assertThat(result).hasSize(1);
            assertThat(result.getFirst().clientId()).isEqualTo("hub");
            assertThat(result.getFirst().clientName()).isEqualTo("Sekanko Hub");
            assertThat(result.getFirst().consentedScopes()).containsExactlyInAnyOrder("openid", "profile");
            assertThat(result.getFirst().authorizations()).extracting(ClientAccess.Grant::grantType)
                    .containsExactly("authorization_code", "refresh_token");
        }

        @Test
        void keepsClientWithoutConsent() {
            givenConsents();
            givenAuthorizations(new AuthorizationRow("id-2", "api", "API", grant("client_credentials")));

            assertThat(queries.findByPrincipal("johnny"))
                    .singleElement()
                    .satisfies(access -> {
                        assertThat(access.clientId()).isEqualTo("api");
                        assertThat(access.consentedScopes()).isEmpty();
                        assertThat(access.authorizations()).hasSize(1);
                    });
        }

        @Test
        void keepsClientWithConsentButNoAuthorization() {
            givenConsents(new ConsentRow("id-1", "hub", "Sekanko Hub", Set.of("openid")));
            givenAuthorizations();

            assertThat(queries.findByPrincipal("johnny"))
                    .singleElement()
                    .satisfies(access -> assertThat(access.authorizations()).isEmpty());
        }

        @Test
        void listsEachClientSeparately() {
            givenConsents(new ConsentRow("id-1", "hub", "Sekanko Hub", Set.of("openid")));
            givenAuthorizations(new AuthorizationRow("id-2", "api", "API", grant("authorization_code")));

            assertThat(queries.findByPrincipal("johnny")).extracting(ClientAccess::clientId)
                    .containsExactly("hub", "api");
        }
    }

    @Nested
    class Scopes {

        @Test
        void stripsPrefixOfConsentAuthorities() {
            assertThat(ClientAccessQueries.scopes("SCOPE_openid,SCOPE_profile")).containsExactly("openid", "profile");
        }

        @Test
        void keepsAuthorizationScopesAsTheyAre() {
            assertThat(ClientAccessQueries.scopes("openid, email")).containsExactly("openid", "email");
        }

        @Test
        void isEmptyForNullAndBlank() {
            assertThat(ClientAccessQueries.scopes(null)).isEmpty();
            assertThat(ClientAccessQueries.scopes("  ")).isEmpty();
        }
    }
}
