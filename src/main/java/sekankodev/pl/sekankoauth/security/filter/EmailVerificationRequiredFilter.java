package sekankodev.pl.sekankoauth.security.filter;

import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;

/**
 * Sends a logged-in user whose e-mail verification is overdue from the authorization endpoint to the account page,
 * where the verification e-mail can be resent. Without it the client application would get an authorization code
 * that cannot be exchanged (the token customizer refuses tokens for such accounts).
 */
public class EmailVerificationRequiredFilter extends AuthenticatedUserRedirectFilter {
    public static final String REDIRECT_URL = "/account?verificationRequired";

    public EmailVerificationRequiredFilter(String authorizationEndpointPath, UserQueryService userQueryService) {
        super(PathPatternRequestMatcher.withDefaults().matcher(authorizationEndpointPath),
                userQueryService::isEmailVerificationOverdue, REDIRECT_URL, "e-mail verification overdue");
    }
}
