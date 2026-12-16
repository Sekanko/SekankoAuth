package sekankodev.pl.sekankoauth.authserver.client;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.util.StringUtils;

import java.util.function.Consumer;

/**
 * Authorization request check: a disabled client, or a user without the role the client requires, gets the
 * OAuth2 error {@code access_denied}, redirected back to the client's redirect URI (RFC 6749 4.1.2.1).
 * <p>
 * Runs after the redirect URI is validated, so the error is never redirected to an unregistered address.
 * The roles come from the authenticated principal (the role check is skipped for an anonymous request, which is
 * sent to the login page first); the same rule is checked again against the database
 * when tokens are issued ({@link sekankodev.pl.sekankoauth.authserver.service.UserClaimsTokenCustomizer}).
 */
public final class ClientAccessValidator implements Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> {
    private static final String ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1";

    /**
     * {@code setAuthenticationValidator} replaces the default redirect URI and scope validators, so they are
     * composed here: the default ones first, this check after them.
     */
    public static Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> withDefaultValidators() {
        return OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR
                .andThen(OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_SCOPE_VALIDATOR)
                .andThen(new ClientAccessValidator());
    }

    @Override
    public void accept(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        RegisteredClient client = context.getRegisteredClient();
        if (SekankoClientSettings.isDisabled(client.getClientSettings())) {
            throw accessDenied(context, "Client is disabled");
        }
        String requiredRole = SekankoClientSettings.requiredRole(client.getClientSettings());
        if (requiredRole != null && isLoggedIn(context.getAuthentication().getPrincipal())
                && !hasAuthority((Authentication) context.getAuthentication().getPrincipal(), requiredRole)) {
            throw accessDenied(context, "User lacks the role required by the client");
        }
    }

    /**
     * In Spring Authorization Server 7 this validator runs before the check that the principal is authenticated,
     * so an anonymous request reaches it. It must be left to go to the login page; the request replayed after the
     * login is validated again.
     */
    private static boolean isLoggedIn(Object principal) {
        return principal instanceof Authentication authentication
                && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken);
    }

    private static boolean hasAuthority(Authentication authentication, String authority) {
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(authority::equals);
    }

    private static OAuth2AuthorizationCodeRequestAuthenticationException accessDenied(
            OAuth2AuthorizationCodeRequestAuthenticationContext context, String description) {
        OAuth2AuthorizationCodeRequestAuthenticationToken request = context.getAuthentication();
        String redirectUri = StringUtils.hasText(request.getRedirectUri())
                ? request.getRedirectUri()
                : context.getRegisteredClient().getRedirectUris().iterator().next();
        OAuth2AuthorizationCodeRequestAuthenticationToken result = new OAuth2AuthorizationCodeRequestAuthenticationToken(
                request.getAuthorizationUri(), request.getClientId(), (Authentication) request.getPrincipal(),
                redirectUri, request.getState(), request.getScopes(), request.getAdditionalParameters());
        result.setAuthenticated(true);
        return new OAuth2AuthorizationCodeRequestAuthenticationException(
                new OAuth2Error(OAuth2ErrorCodes.ACCESS_DENIED, description, ERROR_URI), result);
    }
}
