package sekankodev.pl.sekankoauth.authserver;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import sekankodev.pl.sekankoauth.user.UserQueryService;

import java.io.IOException;

/**
 * Sends a logged-in user whose e-mail verification is overdue from the authorization endpoint to the account page,
 * where the verification e-mail can be resent. Without it the client application would get an authorization code
 * that cannot be exchanged (the token customizer refuses tokens for such accounts).
 * <p>
 * Not a bean on purpose: Spring Boot would also register a Filter bean in the servlet container, outside the chain.
 */
@Slf4j
public class EmailVerificationRequiredFilter extends OncePerRequestFilter {
    public static final String REDIRECT_URL = "/account?verificationRequired";

    private static final AuthenticationTrustResolver TRUST_RESOLVER = new AuthenticationTrustResolverImpl();

    private final RequestMatcher authorizationEndpoint;
    private final UserQueryService userQueryService;

    public EmailVerificationRequiredFilter(String authorizationEndpointPath, UserQueryService userQueryService) {
        this.authorizationEndpoint = PathPatternRequestMatcher.withDefaults().matcher(authorizationEndpointPath);
        this.userQueryService = userQueryService;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !authorizationEndpoint.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (TRUST_RESOLVER.isAuthenticated(authentication)
                && userQueryService.isEmailVerificationOverdue(authentication.getName())) {
            log.info("Authorization request of '{}' redirected to the account page: e-mail verification overdue",
                    authentication.getName());
            response.sendRedirect(request.getContextPath() + REDIRECT_URL);
            return;
        }
        chain.doFilter(request, response);
    }
}
