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
import sekankodev.pl.sekankoauth.authserver.TokenProperties;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.user.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.UserRegistrationService;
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
    private static final String HUB = "sekanko-hub";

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

    private static RegisteredClient.Builder hubClient(String... scopes) {
        RegisteredClient.Builder builder = RegisteredClient.withId("existing-id")
                .clientId(HUB)
                .clientSecret("{bcrypt}existing")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://127.0.0.1:3000/login/oauth2/code/" + HUB);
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

    private void stubClientUpToDate() {
        RegisteredClient upToDate = hubClient(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL)
                .postLogoutRedirectUri("http://127.0.0.1:3000/")
                .clientSettings(SekankoClientSettings.newClient().requireAuthorizationConsent(false).build())
                .tokenSettings(tokenProperties.toTokenSettings())
                .build();
        when(registeredClientRepository.findByClientId(HUB)).thenReturn(upToDate);
    }

    @Test
    void runsOnlyInLocalProfile() {
        // seeds a known password and client secret - must never run in production
        assertThat(LocalDataInitializer.class.getAnnotation(Profile.class).value()).containsExactly(Profiles.LOCAL);
    }

    @Test
    void createsTestAccountWhenMissing() {
        stubClientUpToDate();

        initializer.run();

        verify(registrationService).register(new RegisterRequest("sekanko", "1234", "sekanko", "kontakt@sekankodev.pl", true));
    }

    @Test
    void keepsExistingTestAccount() {
        stubUserExists();
        stubClientUpToDate();

        initializer.run();

        verifyNoInteractions(registrationService);
    }

    @Test
    void toleratesAccountCreatedConcurrently() {
        // e.g. another instance registered it between existsByLogin and register
        doThrow(new UserAlreadyExistsException()).when(registrationService).register(any());
        stubClientUpToDate();

        assertThatNoException().isThrownBy(() -> initializer.run());

        // the client is still initialized
        verify(registeredClientRepository).findByClientId(HUB);
    }

    @Test
    void stopsOnOtherRegistrationErrors() {
        IllegalStateException missingRole = new IllegalStateException("no base role");
        doThrow(missingRole).when(registrationService).register(any());

        assertThatThrownBy(() -> initializer.run()).isSameAs(missingRole);

        verifyNoInteractions(registeredClientRepository);
    }

    @Test
    void registersHubClientWhenMissing() {
        stubUserExists();
        when(registeredClientRepository.findByClientId(HUB)).thenReturn(null);
        when(passwordEncoder.encode("hub-secret")).thenReturn("{bcrypt}hashed-secret");

        initializer.run();

        verify(registeredClientRepository).save(savedClient.capture());
        RegisteredClient client = savedClient.getValue();
        assertThat(client.getClientId()).isEqualTo(HUB);
        assertThat(client.getId()).isNotBlank();
        assertThat(client.getClientSecret()).isEqualTo("{bcrypt}hashed-secret");
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        assertThat(client.getAuthorizationGrantTypes())
                .containsExactlyInAnyOrder(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN);
        assertThat(client.getRedirectUris()).containsExactly("http://127.0.0.1:3000/login/oauth2/code/sekanko-hub");
        assertThat(client.getScopes()).containsExactlyInAnyOrder(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL);
        // first-party client: no consent page, but PKCE like everywhere
        assertThat(client.getClientSettings().isRequireAuthorizationConsent()).isFalse();
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
    }

    @Test
    void addsEmailScopeToOlderClient() {
        stubUserExists();
        RegisteredClient older = hubClient(OidcScopes.OPENID, OidcScopes.PROFILE).build();
        when(registeredClientRepository.findByClientId(HUB)).thenReturn(older);

        initializer.run();

        verify(registeredClientRepository).save(savedClient.capture());
        RegisteredClient updated = savedClient.getValue();
        assertThat(updated.getScopes()).containsExactlyInAnyOrder(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL);
        // everything else is kept - in particular the id (update, not a second client) and the secret
        assertThat(updated.getId()).isEqualTo("existing-id");
        assertThat(updated.getClientSecret()).isEqualTo("{bcrypt}existing");
        assertThat(updated.getRedirectUris()).isEqualTo(older.getRedirectUris());
        assertThat(updated.getClientSettings().isRequireProofKey()).isTrue();
        verify(passwordEncoder, never()).encode(anyString());
    }

    @Test
    void leavesUpToDateClientAlone() {
        stubUserExists();
        stubClientUpToDate();

        initializer.run();

        verify(registeredClientRepository, never()).save(any());
        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void ignoresCommandLineArguments() {
        stubUserExists();
        stubClientUpToDate();

        assertThatNoException().isThrownBy(() -> initializer.run("--foo", "bar"));
    }
}
