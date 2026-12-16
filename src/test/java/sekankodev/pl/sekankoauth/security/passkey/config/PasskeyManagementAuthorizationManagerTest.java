package sekankodev.pl.sekankoauth.security.passkey.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.authorization.FactorAuthorizationDecision;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PasskeyManagementAuthorizationManagerTest {
    @Mock
    private PasskeyService passkeyService;

    private static final Duration VALIDITY = Duration.ofHours(2);

    /**
     * FACTOR_* authorities as Spring creates them at login: with the time of the login.
     */
    private AuthorizationResult authorize(String... authorities) {
        return authorize(Arrays.stream(authorities)
                .<GrantedAuthority>map(authority -> authority.startsWith("FACTOR_")
                        ? FactorGrantedAuthority.fromAuthority(authority) : new SimpleGrantedAuthority(authority))
                .toList());
    }

    private AuthorizationResult authorize(List<GrantedAuthority> authorities) {
        Authentication authentication = UsernamePasswordAuthenticationToken.authenticated("johnny", null, authorities);
        return new PasskeyManagementAuthorizationManager<>("ROLE_ADMIN", VALIDITY, passkeyService)
                .authorize(() -> authentication, new Object());
    }

    @Test
    void deniesNonAdministratorWithoutAskingForPasskey() {
        AuthorizationResult result = authorize("ROLE_USER", FactorGrantedAuthority.WEBAUTHN_AUTHORITY);

        assertThat(result.isGranted()).isFalse();
        assertThat(result).isNotInstanceOf(FactorAuthorizationDecision.class);
        verifyNoInteractions(passkeyService);
    }

    @Test
    void grantsFirstPasskeyWithLoginOnly() {
        when(passkeyService.hasPasskeys("johnny")).thenReturn(false);

        assertThat(authorize("ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY).isGranted()).isTrue();
    }

    @Test
    void asksForPasskeyOnceTheAccountHasOne() {
        when(passkeyService.hasPasskeys("johnny")).thenReturn(true);

        AuthorizationResult result = authorize("ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY);

        assertThat(result.isGranted()).isFalse();
        assertThat(result).isInstanceOfSatisfying(FactorAuthorizationDecision.class, decision ->
                assertThat(decision.getFactorErrors())
                        .extracting(error -> error.getRequiredFactor().getAuthority())
                        .containsExactly(FactorGrantedAuthority.WEBAUTHN_AUTHORITY));
    }

    @Test
    void grantsAfterPasskeyWasConfirmed() {
        when(passkeyService.hasPasskeys("johnny")).thenReturn(true);

        assertThat(authorize("ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY,
                FactorGrantedAuthority.WEBAUTHN_AUTHORITY).isGranted()).isTrue();
    }

    @Test
    void asksForPasskeyAgainWhenTheConfirmationIsOlderThanTheValidity() {
        when(passkeyService.hasPasskeys("johnny")).thenReturn(true);
        GrantedAuthority oldPasskey = FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY)
                .issuedAt(Instant.now().minus(VALIDITY).minusSeconds(1)).build();

        AuthorizationResult result = authorize(List.of(new SimpleGrantedAuthority("ROLE_ADMIN"), oldPasskey));

        assertThat(result.isGranted()).isFalse();
        assertThat(result).isInstanceOfSatisfying(FactorAuthorizationDecision.class, decision ->
                assertThat(decision.getFactorErrors()).singleElement().satisfies(error -> {
                    assertThat(error.getRequiredFactor().getAuthority()).isEqualTo(FactorGrantedAuthority.WEBAUTHN_AUTHORITY);
                    assertThat(error.isExpired()).isTrue();
                }));
    }
}
