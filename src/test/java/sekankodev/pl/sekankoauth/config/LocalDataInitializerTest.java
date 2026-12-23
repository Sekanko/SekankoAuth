package sekankodev.pl.sekankoauth.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import sekankodev.pl.sekankoauth.authserver.config.TokenProperties;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.service.UserRegistrationService;
import sekankodev.pl.sekankoauth.user.dto.RegisterRequest;
import sekankodev.pl.sekankoauth.user.exception.UserAlreadyExistsException;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class LocalDataInitializerTest {
    private static final String HOIDLE = "hoi4dle";
    private static final String VENICEVOTE = "venicevote";
    private static final String CALLBACK = "/api/auth/callback/sekanko";

    @Mock
    private UserRegistrationService registrationService;
    @Mock
    private SekankoUserRepository userRepository;
    @Mock
    private RegisteredClientRepository registeredClientRepository;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Spy
    private TokenProperties tokenProperties =
            new TokenProperties(Duration.ofMinutes(15), Duration.ofDays(30), Duration.ofMinutes(5));

    @InjectMocks
    private LocalDataInitializer initializer;

    @Captor
    private ArgumentCaptor<RegisteredClient> savedClient;

    private static RegisteredClient.Builder hoidleClient(String... scopes) {
        RegisteredClient.Builder builder = RegisteredClient.withId("existing-id")
                .clientId(HOIDLE)
                .clientSecret("{bcrypt}existing")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://127.0.0.1:3000" + CALLBACK);
        for (String scope : scopes) {
            builder.scope(scope);
        }
        return builder;
    }

    /**
     * Account already there and client up to date - isolates the part under test.
     */
    private void stubUserExists() {
        when(userRepository.existsByLogin("sekanko")).thenReturn(true);
    }

    private void stubClientsUpToDate() {
        stubHoidleUpToDate();
        stubVeniceVoteUpToDate();
    }

    private void stubVeniceVoteUpToDate() {
        RegisteredClient upToDate = RegisteredClient.withId("venicevote-id")
                .clientId(VENICEVOTE)
                .clientSecret("{bcrypt}existing")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost:4200/api/auth/callback")
                .postLogoutRedirectUri("http://localhost:4200/")
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .clientSettings(SekankoClientSettings.newClient().requireAuthorizationConsent(false).build())
                .tokenSettings(tokenProperties.toTokenSettings())
                .build();
        when(registeredClientRepository.findByClientId(VENICEVOTE)).thenReturn(upToDate);
    }

    private void stubHoidleUpToDate() {
        RegisteredClient upToDate = hoidleClient(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL)
                .redirectUri("http://localhost:3000" + CALLBACK)
                .postLogoutRedirectUri("http://127.0.0.1:3000/")
                .postLogoutRedirectUri("http://localhost:3000/")
                .clientSettings(SekankoClientSettings.newClient().requireAuthorizationConsent(false).build())
                .tokenSettings(tokenProperties.toTokenSettings())
                .build();
        when(registeredClientRepository.findByClientId(HOIDLE)).thenReturn(upToDate);
    }

    @Test
    void runsOnlyInLocalProfile() {
        // seeds a known password and client secret - must never run in production
        assertThat(LocalDataInitializer.class.getAnnotation(Profile.class).value()).containsExactly(Profiles.LOCAL);
    }

    @Test
    void createsTestAccountWhenMissing() {
        stubClientsUpToDate();

        initializer.run();

        verify(registrationService).register(new RegisterRequest("sekanko", "1234", "sekanko", "kontakt@sekankodev.pl", true));
    }

    @Test
    void keepsExistingTestAccount() {
        stubUserExists();
        stubClientsUpToDate();

        initializer.run();

        verifyNoInteractions(registrationService);
    }

    @Test
    void toleratesAccountCreatedConcurrently() {
        // e.g. another instance registered it between existsByLogin and register
        doThrow(new UserAlreadyExistsException()).when(registrationService).register(any());
        stubClientsUpToDate();

        assertThatNoException().isThrownBy(() -> initializer.run());

        // the client is still initialized
        verify(registeredClientRepository).findByClientId(HOIDLE);
    }

    @Test
    void stopsOnOtherRegistrationErrors() {
        IllegalStateException missingRole = new IllegalStateException("no base role");
        doThrow(missingRole).when(registrationService).register(any());

        assertThatThrownBy(() -> initializer.run()).isSameAs(missingRole);

        verifyNoInteractions(registeredClientRepository);
    }

    @Test
    void registersHoidleClientWhenMissing() {
        stubUserExists();
        stubVeniceVoteUpToDate();
        when(registeredClientRepository.findByClientId(HOIDLE)).thenReturn(null);
        when(passwordEncoder.encode("hoi4dle-secret")).thenReturn("{bcrypt}hashed-secret");

        initializer.run();

        verify(registeredClientRepository).save(savedClient.capture());
        RegisteredClient client = savedClient.getValue();
        assertThat(client.getClientId()).isEqualTo(HOIDLE);
        assertThat(client.getId()).isNotBlank();
        assertThat(client.getClientSecret()).isEqualTo("{bcrypt}hashed-secret");
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        assertThat(client.getAuthorizationGrantTypes())
                .containsExactlyInAnyOrder(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN);
        // Auth.js builds the redirect URI from the address the browser used, so both loopback names are registered
        assertThat(client.getRedirectUris()).containsExactlyInAnyOrder(
                "http://127.0.0.1:3000/api/auth/callback/sekanko", "http://localhost:3000/api/auth/callback/sekanko");
        assertThat(client.getPostLogoutRedirectUris()).containsExactlyInAnyOrder(
                "http://127.0.0.1:3000/", "http://localhost:3000/");
        assertThat(client.getScopes()).containsExactlyInAnyOrder(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL);
        // first-party client: no consent page, but PKCE like everywhere
        assertThat(client.getClientSettings().isRequireAuthorizationConsent()).isFalse();
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
    }

    @Test
    void registersVeniceVoteClientWhenMissing() {
        stubUserExists();
        stubHoidleUpToDate();
        when(registeredClientRepository.findByClientId(VENICEVOTE)).thenReturn(null);
        when(passwordEncoder.encode("venicevote-secret")).thenReturn("{bcrypt}hashed-secret");

        initializer.run();

        verify(registeredClientRepository).save(savedClient.capture());
        RegisteredClient client = savedClient.getValue();
        assertThat(client.getClientId()).isEqualTo(VENICEVOTE);
        assertThat(client.getClientSecret()).isEqualTo("{bcrypt}hashed-secret");
        assertThat(client.getRedirectUris()).containsExactly("http://localhost:4200/api/auth/callback");
        assertThat(client.getPostLogoutRedirectUris()).containsExactly("http://localhost:4200/");
        // no e-mail: VeniceVote does not need it
        assertThat(client.getScopes()).containsExactlyInAnyOrder(OidcScopes.OPENID, OidcScopes.PROFILE);
        assertThat(client.getClientSettings().isRequireAuthorizationConsent()).isFalse();
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
    }

    @Test
    void addsMissingScopesAndUrisToOlderClient() {
        stubUserExists();
        stubVeniceVoteUpToDate();
        RegisteredClient older = hoidleClient(OidcScopes.OPENID, OidcScopes.PROFILE).build();
        when(registeredClientRepository.findByClientId(HOIDLE)).thenReturn(older);

        initializer.run();

        verify(registeredClientRepository).save(savedClient.capture());
        RegisteredClient updated = savedClient.getValue();
        assertThat(updated.getScopes()).containsExactlyInAnyOrder(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL);
        assertThat(updated.getRedirectUris()).containsExactlyInAnyOrder(
                "http://127.0.0.1:3000/api/auth/callback/sekanko", "http://localhost:3000/api/auth/callback/sekanko");
        // everything else is kept - in particular the id (update, not a second client) and the secret
        assertThat(updated.getId()).isEqualTo("existing-id");
        assertThat(updated.getClientSecret()).isEqualTo("{bcrypt}existing");
        assertThat(updated.getClientSettings().isRequireProofKey()).isTrue();
        verify(passwordEncoder, never()).encode(anyString());
    }

    @Test
    void leavesUpToDateClientAlone() {
        stubUserExists();
        stubClientsUpToDate();

        initializer.run();

        verify(registeredClientRepository, never()).save(any());
        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void ignoresCommandLineArguments() {
        stubUserExists();
        stubClientsUpToDate();

        assertThatNoException().isThrownBy(() -> initializer.run("--foo", "bar"));
    }
}
