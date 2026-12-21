package sekankodev.pl.sekankoauth.authserver.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.authserver.config.JwkProperties;
import sekankodev.pl.sekankoauth.user.dto.UserTokenClaims;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;

/**
 * Adds user claims to issued JWTs.
 * <p>
 * The principal stored in the authorization is a plain User (allowlist of the JDBC authorization service),
 * so the user id and roles are loaded from the database by login.
 * {@code sub} is the user UUID in the access token and the ID token (and in /userinfo, see
 * {@link OidcUserInfoService}) - unlike the login, the id never changes.
 * <p>
 * Also the single place where tokens are refused: it runs on every issue, so a refresh token stops working as soon
 * as its client is disabled, the user is gone or loses the role the client requires (the token endpoint turns the
 * exception into a 400 response). A user grant whose login cannot be resolved is refused too: no token without checks. Every token gets the {@code kid} of the signing key, because the JWKS may hold several keys.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class UserClaimsTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {
    private final UserQueryService userQueryService;
    private final JwkProperties jwkProperties;

    @Override
    public void customize(JwtEncodingContext context) {
        context.getJwsHeader().keyId(jwkProperties.signingKeyId());
        ClientSettings clientSettings = context.getRegisteredClient().getClientSettings();
        if (SekankoClientSettings.isDisabled(clientSettings)) {
            log.info("Refused to issue {} for disabled client '{}'",
                    context.getTokenType().getValue(), context.getRegisteredClient().getClientId());
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT, "Client is disabled", null));
        }
        if (!isUserGrant(context.getAuthorizationGrantType())) {
            return;
        }
        boolean accessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
        boolean idToken = OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue());
        if (!accessToken && !idToken) {
            return;
        }

        String login = resolveLogin(context.getPrincipal().getPrincipal());
        if (login == null) {
            log.warn("Refused to issue {} for client '{}': the login cannot be resolved from the principal",
                    context.getTokenType().getValue(), context.getRegisteredClient().getClientId());
            throw invalidGrant("User cannot be resolved");
        }

        UserTokenClaims user = userQueryService.findTokenClaims(login).orElse(null);
        if (user == null) {
            // e.g. the account was deleted after the authorization was granted
            log.info("Refused to issue {} for missing user '{}' (client '{}')",
                    context.getTokenType().getValue(), login, context.getRegisteredClient().getClientId());
            throw invalidGrant("User not found");
        }
        if (!user.enabled()) {
            // an existing session or refresh token must not outlive disabling the account;
            // the token endpoint turns this into a 400 invalid_grant response
            log.info("Refused to issue {} for disabled account '{}' (client '{}')",
                    context.getTokenType().getValue(), login, context.getRegisteredClient().getClientId());
            throw invalidGrant("Account is disabled");
        }
        if (user.verificationOverdue()) {
            // the user can still log in to the account page, but not into client applications
            log.info("Refused to issue {} for account '{}' with an overdue e-mail verification (client '{}')",
                    context.getTokenType().getValue(), login, context.getRegisteredClient().getClientId());
            throw invalidGrant("E-mail address verification required");
        }

        String requiredRole = SekankoClientSettings.requiredRole(clientSettings);
        if (requiredRole != null && !user.roles().contains(requiredRole)) {
            log.info("Refused to issue {} for '{}' lacking role '{}' required by client '{}'",
                    context.getTokenType().getValue(), login, requiredRole, context.getRegisteredClient().getClientId());
            throw invalidGrant("Role required by the client is missing");
        }

        context.getClaims().claims(claims -> {
            claims.put("sub", user.id().toString());
            if (accessToken) {
                claims.put("login", user.login());
                claims.put("roles", user.roles());
                claims.put("aud", Audiences.forAccessToken(
                        context.getRegisteredClient().getClientId(), context.getAuthorizedScopes()));
            }
        });
    }

    /**
     * In client_credentials the principal is the client itself, so its client_id would be taken for a login and
     * a user with that login would lend its id and roles to the client's token.
     */
    private static boolean isUserGrant(AuthorizationGrantType grantType) {
        return AuthorizationGrantType.AUTHORIZATION_CODE.equals(grantType)
                || AuthorizationGrantType.REFRESH_TOKEN.equals(grantType);
    }

    private static OAuth2AuthenticationException invalidGrant(String description) {
        return new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, description, null));
    }

    private static String resolveLogin(Object principal) {
        return switch (principal) {
            case UserDetails userDetails -> userDetails.getUsername();
            case String login -> login;
            case null, default -> null;
        };
    }
}
