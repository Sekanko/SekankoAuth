package sekankodev.pl.sekankoauth.security.passkey.config;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationRequestToken;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;
import sekankodev.pl.sekankoauth.user.dto.UserTokenClaims;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PasskeyAuthenticationProviderTest {
    private static final Authentication JOHNNY_PASSWORD = UsernamePasswordAuthenticationToken.authenticated("johnny", null,
            AuthorityUtils.createAuthorityList("ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY));

    @Mock
    private WebAuthnRelyingPartyOperations relyingParty;
    @Mock
    private UserQueryService userQueryService;
    @Mock
    private SecurityContextHolderStrategy securityContextHolderStrategy;

    private final RelyingPartyAuthenticationRequest webAuthnRequest = mock(RelyingPartyAuthenticationRequest.class);
    private final WebAuthnAuthenticationRequestToken token = new WebAuthnAuthenticationRequestToken(webAuthnRequest);

    private PasskeyAuthenticationProvider provider;

    @BeforeEach
    void setUp() {
        provider = new PasskeyAuthenticationProvider(relyingParty, userQueryService, securityContextHolderStrategy);
    }

    private void loggedInAs(Authentication current) {
        when(securityContextHolderStrategy.getContext()).thenReturn(new SecurityContextImpl(current));
    }

    private void passkeyOf(String login) {
        when(relyingParty.authenticate(webAuthnRequest)).thenReturn(ImmutablePublicKeyCredentialUserEntity.builder()
                .id(Bytes.random()).name(login).displayName(login).build());
    }

    private static UserTokenClaims account(boolean enabled) {
        return new UserTokenClaims(UUID.randomUUID(), "johnny", Set.of("ROLE_USER", "ROLE_ADMIN"), enabled, false);
    }

    @Nested
    class Authenticate {

        @Test
        void confirmsPasskeyOfLoggedInUser() {
            loggedInAs(JOHNNY_PASSWORD);
            passkeyOf("johnny");
            when(userQueryService.findTokenClaims("johnny")).thenReturn(Optional.of(account(true)));

            Authentication result = provider.authenticate(token);

            assertThat(result).isInstanceOf(UsernamePasswordAuthenticationToken.class);
            assertThat(result.isAuthenticated()).isTrue();
            assertThat(result.getName()).isEqualTo("johnny");
            assertThat(result.getPrincipal()).isInstanceOfSatisfying(User.class, user ->
                    assertThat(AuthorityUtils.authorityListToSet(user.getAuthorities()))
                            .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN"));
            assertThat(AuthorityUtils.authorityListToSet(result.getAuthorities()))
                    .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN", FactorGrantedAuthority.WEBAUTHN_AUTHORITY);
            assertThat(result.getAuthorities())
                    .filteredOn(FactorGrantedAuthority.class::isInstance)
                    .extracting(GrantedAuthority::getAuthority)
                    .containsExactly(FactorGrantedAuthority.WEBAUTHN_AUTHORITY);
        }

        @Test
        void isNotALoginOfItsOwn() {
            when(securityContextHolderStrategy.getContext()).thenReturn(new SecurityContextImpl());

            assertThatThrownBy(() -> provider.authenticate(token)).isInstanceOf(BadCredentialsException.class);

            verifyNoInteractions(relyingParty, userQueryService);
        }

        @Test
        void isNotALoginOfItsOwnForAnonymous() {
            loggedInAs(new AnonymousAuthenticationToken("key", "anonymousUser",
                    AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));

            assertThatThrownBy(() -> provider.authenticate(token)).isInstanceOf(BadCredentialsException.class);

            verifyNoInteractions(relyingParty, userQueryService);
        }

        @Test
        void rejectsPasskeyOfAnotherAccount() {
            loggedInAs(JOHNNY_PASSWORD);
            passkeyOf("admin");

            assertThatThrownBy(() -> provider.authenticate(token)).isInstanceOf(BadCredentialsException.class);

            verifyNoInteractions(userQueryService);
        }

        @Test
        void rejectsInvalidPasskey() {
            loggedInAs(JOHNNY_PASSWORD);
            when(relyingParty.authenticate(webAuthnRequest)).thenThrow(new IllegalArgumentException("bad signature"));

            assertThatThrownBy(() -> provider.authenticate(token))
                    .isInstanceOf(BadCredentialsException.class)
                    .hasMessageContaining("bad signature");
        }

        @Test
        void rejectsBlockedAccount() {
            loggedInAs(JOHNNY_PASSWORD);
            passkeyOf("johnny");
            when(userQueryService.findTokenClaims("johnny")).thenReturn(Optional.of(account(false)));

            assertThatThrownBy(() -> provider.authenticate(token)).isInstanceOf(DisabledException.class);
        }

        @Test
        void rejectsDeletedAccount() {
            loggedInAs(JOHNNY_PASSWORD);
            passkeyOf("johnny");
            when(userQueryService.findTokenClaims("johnny")).thenReturn(Optional.empty());

            assertThatThrownBy(() -> provider.authenticate(token)).isInstanceOf(BadCredentialsException.class);
        }
    }

    @Nested
    class Supports {

        @Test
        void supportsOnlyWebAuthnRequests() {
            assertThat(provider.supports(WebAuthnAuthenticationRequestToken.class)).isTrue();
            assertThat(provider.supports(UsernamePasswordAuthenticationToken.class)).isFalse();
        }
    }
}
