package sekankodev.pl.sekankoauth.authserver;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.user.UserQueryService;

/**
 * Adds user claims to issued JWTs.
 * <p>
 * The principal stored in the authorization is a plain User (allowlist of the JDBC authorization service),
 * so the user id and roles are loaded from the database by login.
 * {@code sub} is the user UUID in the access token and the ID token (and in /userinfo, see
 * {@link OidcUserInfoService}) - unlike the login, the id never changes.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class UserClaimsTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {
    private final UserQueryService userQueryService;

    @Override
    public void customize(JwtEncodingContext context) {
        boolean accessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
        boolean idToken = OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue());
        if (!accessToken && !idToken) {
            return;
        }

        String login = resolveLogin(context.getPrincipal().getPrincipal());
        if (login == null) {
            return;
        }

        userQueryService.findTokenClaims(login).ifPresentOrElse(
                user -> context.getClaims().claims(claims -> {
                    claims.put("sub", user.id().toString());
                    if (accessToken) {
                        claims.put("login", user.login());
                        claims.put("roles", user.roles());
                    }
                }),
                () -> log.warn("User '{}' not found while issuing {} for client '{}'; "
                                + "token issued without custom claims (sub = login, no roles)",
                        login, context.getTokenType().getValue(), context.getRegisteredClient().getClientId())
        );
    }

    private static String resolveLogin(Object principal) {
        return switch (principal) {
            case UserDetails userDetails -> userDetails.getUsername();
            case String login -> login;
            case null, default -> null;
        };
    }
}
