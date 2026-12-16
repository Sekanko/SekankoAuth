package sekankodev.pl.sekankoauth.audit.listener;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationExchange;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;

import sekankodev.pl.sekankoauth.audit.model.SecurityEventType;
import sekankodev.pl.sekankoauth.audit.service.SecurityEventService;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthenticationAuditListenerTest {
    @Mock
    private SecurityEventService events;

    @Mock
    private SekankoUserRepository userRepo;

    @InjectMocks
    private AuthenticationAuditListener listener;

    @Nested
    class OnSuccess {

        @Test
        void recordsFormLogin() {
            User user = new User("johnny", "", List.of());

            listener.onSuccess(new AuthenticationSuccessEvent(
                    UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities())));

            verify(events).record(SecurityEventType.LOGIN_SUCCESS, "johnny", null);
        }

        @Test
        void recordsDiscordLoginNamedAfterLocalAccount() {
            ClientRegistration registration = ClientRegistration.withRegistrationId("discord")
                    .clientId("id").authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .redirectUri("http://localhost/cb").authorizationUri("http://localhost/auth")
                    .tokenUri("http://localhost/token").build();
            OAuth2AuthorizationExchange exchange = new OAuth2AuthorizationExchange(
                    OAuth2AuthorizationRequest.authorizationCode().clientId("id")
                            .authorizationUri("http://localhost/auth").build(),
                    OAuth2AuthorizationResponse.success("code").redirectUri("http://localhost/cb").build());
            OAuth2AccessToken accessToken = new OAuth2AccessToken(
                    OAuth2AccessToken.TokenType.BEARER, "t", Instant.now(), Instant.now().plusSeconds(60));
            DefaultOAuth2User principal = new DefaultOAuth2User(List.of(), Map.of("sekanko_login", "discord_1"), "sekanko_login");

            listener.onSuccess(new AuthenticationSuccessEvent(
                    new OAuth2LoginAuthenticationToken(registration, exchange, principal, List.of(), accessToken)));

            verify(events).record(SecurityEventType.LOGIN_SUCCESS, "discord_1", null);
        }

        @Test
        void ignoresOtherAuthentications() {
            // e.g. OAuth2ClientAuthenticationToken of the token endpoint or a JWT of /userinfo
            listener.onSuccess(new AuthenticationSuccessEvent(new TestingAuthenticationToken("sekanko-hub", "secret")));

            verifyNoInteractions(events);
        }
    }

    @Nested
    class OnFailure {

        @Test
        void recordsExistingLoginVerbatimWithFailureKind() {
            when(userRepo.existsByLogin("johnny")).thenReturn(true);

            listener.onFailure(new AuthenticationFailureBadCredentialsEvent(
                    new UsernamePasswordAuthenticationToken("johnny", "secret-password"),
                    new BadCredentialsException("bad")));

            verify(events).record(SecurityEventType.LOGIN_FAILURE, "johnny", "BadCredentialsException");
        }

        @ParameterizedTest
        @ValueSource(strings = {"hunter2", "x", "MyS3cretPassw0rd!", "żółw-hasło"})
        void masksUnknownLoginKeepingOnlyTheFirstCharacter(String typed) {
            when(userRepo.existsByLogin(typed)).thenReturn(false);

            listener.onFailure(new AuthenticationFailureBadCredentialsEvent(
                    new UsernamePasswordAuthenticationToken(typed, "secret"), new BadCredentialsException("bad")));

            verify(events).record(SecurityEventType.LOGIN_FAILURE, typed.substring(0, typed.offsetByCodePoints(0, 1)) + "***",
                    "BadCredentialsException");
        }

        @Test
        void keepsBlankLoginAsIs() {
            listener.onFailure(new AuthenticationFailureBadCredentialsEvent(
                    new UsernamePasswordAuthenticationToken("", "secret"), new BadCredentialsException("bad")));

            verify(events).record(SecurityEventType.LOGIN_FAILURE, "", "BadCredentialsException");
            verifyNoInteractions(userRepo);
        }

        @Test
        void ignoresOtherAuthentications() {
            listener.onFailure(new AuthenticationFailureBadCredentialsEvent(
                    new TestingAuthenticationToken("sekanko-hub", "secret"), new BadCredentialsException("bad")));

            verifyNoInteractions(events);
        }
    }
}
