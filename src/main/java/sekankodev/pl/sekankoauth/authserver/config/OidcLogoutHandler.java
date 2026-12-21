package sekankodev.pl.sekankoauth.authserver.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.stereotype.Component;

/**
 * RP-initiated logout ({@code /connect/logout}, called by a client application with its ID token). Besides ending
 * the session here (Spring's default), revokes the tokens of the authorization the ID token belongs to, so the client
 * cannot refresh them anymore. Other authorizations of the user (other clients, other devices) are left alone.
 * An access token already issued stays valid until it expires (JWT).
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OidcLogoutHandler implements LogoutHandler {
    private static final OAuth2TokenType ID_TOKEN = new OAuth2TokenType(OidcParameterNames.ID_TOKEN);

    private final OAuth2AuthorizationService authorizationService;
    private final SecurityContextLogoutHandler sessionLogoutHandler = new SecurityContextLogoutHandler();

    @Override
    public void logout(HttpServletRequest request, HttpServletResponse response, Authentication authentication) {
        if (!(authentication instanceof OidcLogoutAuthenticationToken logout)) {
            return;
        }
        if (logout.isPrincipalAuthenticated()) {
            sessionLogoutHandler.logout(request, response, (Authentication) logout.getPrincipal());
        }

        OAuth2Authorization authorization = authorizationService.findByToken(logout.getIdTokenHint(), ID_TOKEN);
        if (authorization != null) {
            authorizationService.remove(authorization);
            log.info("Tokens of client {} for '{}' revoked on logout",
                    authorization.getRegisteredClientId(), authorization.getPrincipalName());
        }
    }
}
