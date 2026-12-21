package sekankodev.pl.sekankoauth.security.ratelimit;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Rejects the login form for a login locked (for the client address or for any address) before the password is checked, so even the right password
 * does not help until the lock expires. Runs before the authentication filter; the provider itself cannot do it,
 * because for a non-existent login it never gets to the account checks (which would reveal existing logins).
 * <p>
 * Not a bean on purpose: Spring Boot would also register a Filter bean in the servlet container, outside the chain.
 */
public class LoginLockFilter extends OncePerRequestFilter {
    private final RequestMatcher loginRequest;
    private final String usernameParameter;
    private final LoginAttemptService loginAttemptService;
    private final AuthenticationFailureHandler failureHandler;

    public LoginLockFilter(
            String loginProcessingUrl,
            String usernameParameter,
            LoginAttemptService loginAttemptService,
            AuthenticationFailureHandler failureHandler
    ) {
        this.loginRequest = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, loginProcessingUrl);
        this.usernameParameter = usernameParameter;
        this.loginAttemptService = loginAttemptService;
        this.failureHandler = failureHandler;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !loginRequest.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (loginAttemptService.isLocked(request.getParameter(usernameParameter), request.getRemoteAddr())) {
            failureHandler.onAuthenticationFailure(request, response, new LoginTemporarilyLockedException());
            return;
        }
        chain.doFilter(request, response);
    }
}
