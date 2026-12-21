package sekankodev.pl.sekankoauth.authserver.client;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClientAccessValidatorTest {
    private static final String REDIRECT = "http://127.0.0.1:3000/callback";

    private final ClientAccessValidator validator = new ClientAccessValidator();

    private static RegisteredClient client(ClientSettings settings) {
        return RegisteredClient.withId("id-1")
                .clientId("hub")
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(REDIRECT)
                .scope("openid")
                .clientSettings(settings)
                .build();
    }

    private static OAuth2AuthorizationCodeRequestAuthenticationContext context(
            RegisteredClient client, String redirectUri, String... authorities) {
        Authentication principal = UsernamePasswordAuthenticationToken.authenticated("johnny", null,
                java.util.Arrays.stream(authorities).map(SimpleGrantedAuthority::new).toList());
        var request = new OAuth2AuthorizationCodeRequestAuthenticationToken("http://localhost/oauth2/authorize", "hub",
                principal, redirectUri, "xyz", Set.of("openid"), Map.of());
        return OAuth2AuthorizationCodeRequestAuthenticationContext.with(request).registeredClient(client).build();
    }

    private static OAuth2AuthorizationCodeRequestAuthenticationContext contextFor(
            RegisteredClient client, Authentication principal) {
        var request = new OAuth2AuthorizationCodeRequestAuthenticationToken("http://localhost/oauth2/authorize", "hub",
                principal, REDIRECT, "xyz", Set.of("openid"), Map.of());
        return OAuth2AuthorizationCodeRequestAuthenticationContext.with(request).registeredClient(client).build();
    }

    private static ClientSettings.Builder settings() {
        return SekankoClientSettings.newClient();
    }

    @Test
    void allowsAnyUserForUnrestrictedClient() {
        assertThatNoException().isThrownBy(() -> validator.accept(context(client(settings().build()), REDIRECT)));
    }

    @Nested
    class DisabledClient {
        private final RegisteredClient disabled = client(settings().setting(SekankoClientSettings.DISABLED, true).build());

        @Test
        void isRefusedWithAccessDenied() {
            assertThatThrownBy(() -> validator.accept(context(disabled, REDIRECT, "ROLE_USER")))
                    .isInstanceOfSatisfying(OAuth2AuthorizationCodeRequestAuthenticationException.class,
                            ex -> assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.ACCESS_DENIED));
        }

        @Test
        void errorIsRedirectedToTheRequestedUriWithState() {
            assertThatThrownBy(() -> validator.accept(context(disabled, REDIRECT, "ROLE_USER")))
                    .isInstanceOfSatisfying(OAuth2AuthorizationCodeRequestAuthenticationException.class, ex -> {
                        var result = ex.getAuthorizationCodeRequestAuthentication();
                        assertThat(result.getRedirectUri()).isEqualTo(REDIRECT);
                        assertThat(result.getState()).isEqualTo("xyz");
                    });
        }

        @Test
        void errorFallsBackToTheRegisteredRedirectUriWhenRequestHasNone() {
            assertThatThrownBy(() -> validator.accept(context(disabled, null, "ROLE_USER")))
                    .isInstanceOfSatisfying(OAuth2AuthorizationCodeRequestAuthenticationException.class,
                            ex -> assertThat(ex.getAuthorizationCodeRequestAuthentication().getRedirectUri()).isEqualTo(REDIRECT));
        }
    }

    @Nested
    class RequiredRole {
        private final RegisteredClient restricted =
                client(settings().setting(SekankoClientSettings.REQUIRED_ROLE, "ROLE_BETA").build());

        @Test
        void allowsUserWithTheRole() {
            assertThatNoException().isThrownBy(() -> validator.accept(context(restricted, REDIRECT, "ROLE_USER", "ROLE_BETA")));
        }

        @Test
        void refusesUserWithoutTheRole() {
            assertThatThrownBy(() -> validator.accept(context(restricted, REDIRECT, "ROLE_USER")))
                    .isInstanceOfSatisfying(OAuth2AuthorizationCodeRequestAuthenticationException.class,
                            ex -> assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.ACCESS_DENIED));
        }

        @Test
        void leavesAnonymousRequestToTheLoginPage() {
            Authentication anonymous = new AnonymousAuthenticationToken("key", "anonymousUser",
                    java.util.List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS")));

            assertThatNoException().isThrownBy(() -> validator.accept(contextFor(restricted, anonymous)));
        }

        @Test
        void leavesUnauthenticatedRequestToTheLoginPage() {
            Authentication unauthenticated = UsernamePasswordAuthenticationToken.unauthenticated("johnny", null);

            assertThatNoException().isThrownBy(() -> validator.accept(contextFor(restricted, unauthenticated)));
        }

        @Test
        void stillRefusesDisabledClientForAnonymousRequest() {
            RegisteredClient disabled = client(settings().setting(SekankoClientSettings.DISABLED, true)
                    .setting(SekankoClientSettings.REQUIRED_ROLE, "ROLE_BETA").build());
            Authentication anonymous = new AnonymousAuthenticationToken("key", "anonymousUser",
                    java.util.List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS")));

            assertThatThrownBy(() -> validator.accept(contextFor(disabled, anonymous)))
                    .isInstanceOf(OAuth2AuthorizationCodeRequestAuthenticationException.class);
        }
    }

    @Test
    void defaultValidatorsComeFirstSoRedirectUriIsCheckedBeforeAnyErrorIsRedirected() {
        RegisteredClient disabled = client(settings().setting(SekankoClientSettings.DISABLED, true).build());

        assertThatThrownBy(() -> ClientAccessValidator.withDefaultValidators()
                .accept(context(disabled, "http://evil.example/callback", "ROLE_USER")))
                .isInstanceOfSatisfying(OAuth2AuthorizationCodeRequestAuthenticationException.class, ex -> {
                    assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
                    assertThat(ex.getAuthorizationCodeRequestAuthentication().getRedirectUri()).isNull();
                });
    }

    @Test
    void composedValidatorStillAcceptsAllowedRequest() {
        assertThatNoException().isThrownBy(() ->
                ClientAccessValidator.withDefaultValidators().accept(context(client(settings().build()), REDIRECT)));
    }
}
