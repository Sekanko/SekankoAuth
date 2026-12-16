package sekankodev.pl.sekankoauth.security.passkey.config;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationRequestToken;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;
import sekankodev.pl.sekankoauth.user.dto.UserTokenClaims;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Checks a passkey ({@code POST /login/webauthn}) as the second factor of the logged-in user. Replaces Spring's
 * {@code WebAuthnAuthenticationProvider}, which would make a passkey a login of its own: it loads the account with the
 * {@code UserDetailsService} of the login form (no Discord-only accounts) without checking whether the account is
 * blocked, and its result has a WebAuthn principal that the session registry, the token customizer and the stored
 * authorizations do not know.
 * <p>
 * Here a passkey proves nothing without a login: there has to be an authenticated user (password or Discord),
 * the passkey must belong to that user, and the account must not be blocked. The result looks like any other login
 * (a {@link User} principal named after the login, the current roles) plus
 * {@link FactorGrantedAuthority#WEBAUTHN_AUTHORITY}; the filter then adds the authorities of the first factor
 * (MFA enabled on the filter, see {@link PasskeyAuthenticationFilterPostProcessor}).
 */
public class PasskeyAuthenticationProvider implements AuthenticationProvider {
    private static final AuthenticationTrustResolver TRUST_RESOLVER = new AuthenticationTrustResolverImpl();

    private final WebAuthnRelyingPartyOperations relyingParty;
    private final UserQueryService userQueryService;
    private final SecurityContextHolderStrategy securityContextHolderStrategy;

    public PasskeyAuthenticationProvider(WebAuthnRelyingPartyOperations relyingParty, UserQueryService userQueryService) {
        this(relyingParty, userQueryService, SecurityContextHolder.getContextHolderStrategy());
    }

    PasskeyAuthenticationProvider(
            WebAuthnRelyingPartyOperations relyingParty,
            UserQueryService userQueryService,
            SecurityContextHolderStrategy securityContextHolderStrategy
    ) {
        this.relyingParty = relyingParty;
        this.userQueryService = userQueryService;
        this.securityContextHolderStrategy = securityContextHolderStrategy;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        Authentication current = securityContextHolderStrategy.getContext().getAuthentication();
        if (!TRUST_RESOLVER.isAuthenticated(current)) {
            throw new BadCredentialsException("A passkey is only a second factor, log in first");
        }
        String login = passkeyOwner((WebAuthnAuthenticationRequestToken) authentication);
        if (!login.equals(current.getName())) {
            throw new BadCredentialsException("The passkey belongs to another account");
        }
        UserTokenClaims user = userQueryService.findTokenClaims(login)
                .orElseThrow(() -> new BadCredentialsException("The account of the passkey does not exist"));
        if (!user.enabled()) {
            throw new DisabledException("The account is blocked");
        }

        List<GrantedAuthority> roles = user.roles().stream()
                .<GrantedAuthority>map(SimpleGrantedAuthority::new)
                .toList();
        Set<GrantedAuthority> authorities = new LinkedHashSet<>(roles);
        authorities.add(FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY));
        return UsernamePasswordAuthenticationToken.authenticated(new User(user.login(), "", roles), null, authorities);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return WebAuthnAuthenticationRequestToken.class.isAssignableFrom(authentication);
    }

    /**
     * Verifies the signature, challenge, origin and counter (and saves the last use).
     */
    private String passkeyOwner(WebAuthnAuthenticationRequestToken request) {
        try {
            return relyingParty.authenticate(request.getWebAuthnRequest()).getName();
        } catch (RuntimeException e) {
            throw new BadCredentialsException("Passkey verification failed: " + e.getMessage(), e);
        }
    }
}
