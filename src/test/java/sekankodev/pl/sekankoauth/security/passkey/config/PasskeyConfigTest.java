package sekankodev.pl.sekankoauth.security.passkey.config;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialCreationOptionsRequest;
import org.springframework.security.web.webauthn.management.JdbcPublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.MapPublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.MapUserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.web.util.UriComponentsBuilder;
import sekankodev.pl.sekankoauth.security.passkey.repository.PasskeyCredentialRepository;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class PasskeyConfigTest {
    private final PasskeyConfig config = new PasskeyConfig();

    @Nested
    class PasskeyRelyingParty {

        @ParameterizedTest(name = "{0} -> {1}")
        @CsvSource({
                "https://sekankodev.pl, sekankodev.pl",
                "http://localhost:8081, localhost"
        })
        void usesHostOfPublicUrlAsRpIdAndAccountLoginAsUserName(String publicUrl, String rpId) {
            MapPublicKeyCredentialUserEntityRepository userEntities = new MapPublicKeyCredentialUserEntityRepository();
            WebAuthnRelyingPartyOperations relyingParty =
                    config.passkeyRelyingParty(userEntities, new MapUserCredentialRepository(), publicUrl);

            PublicKeyCredentialCreationOptions options = relyingParty.createPublicKeyCredentialCreationOptions(
                    new ImmutablePublicKeyCredentialCreationOptionsRequest(UsernamePasswordAuthenticationToken.authenticated(
                            "johnny", null, AuthorityUtils.createAuthorityList("ROLE_ADMIN"))));

            assertThat(options.getRp().getId()).isEqualTo(rpId);
            assertThat(options.getRp().getName()).isEqualTo("SekankoAuth");
            // the user entity is named after the login, so passkeys are found by the login of the session
            assertThat(options.getUser().getName()).isEqualTo("johnny");
            assertThat(userEntities.findByUsername("johnny")).isNotNull();
        }
    }

    @Nested
    class Origin {

        @ParameterizedTest(name = "{0} -> {1}")
        @CsvSource({
                "https://sekankodev.pl, https://sekankodev.pl",
                "https://sekankodev.pl/, https://sekankodev.pl",
                "http://localhost:8081, http://localhost:8081",
                "http://localhost:8081/path, http://localhost:8081"
        })
        void isSchemeHostAndPort(String publicUrl, String origin) {
            assertThat(PasskeyConfig.origin(UriComponentsBuilder.fromUriString(publicUrl).build())).isEqualTo(origin);
        }
    }

    @Nested
    class PasskeyUserEntities {

        @Test
        void isJdbcRepository() {
            assertThat(config.passkeyUserEntities(new JdbcTemplate())).isInstanceOf(JdbcPublicKeyCredentialUserEntityRepository.class);
        }
    }

    @Nested
    class PasskeyCredentials {

        @Test
        void publishesChangesOfTheJdbcRepository() {
            assertThat(config.passkeyCredentials(new JdbcTemplate(), new MapPublicKeyCredentialUserEntityRepository(),
                    mock(SekankoUserRepository.class), mock(ApplicationEventPublisher.class)))
                    .isInstanceOf(PasskeyCredentialRepository.class);
        }
    }
}
