package sekankodev.pl.sekankoauth.security.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.function.Predicate;

/**
 * Base of the filters that send a logged-in user to a page where something has to be done first (confirm the
 * e-mail address, accept the new terms) before a request matching {@code requestMatcher} may continue.
 * Anonymous requests pass untouched: the authorization rules deal with them.
 * <p>
 * Subclasses are not beans on purpose: Spring Boot would also register a Filter bean in the servlet container,
 * outside the security filter chain.
 */
@Slf4j
public abstract class AuthenticatedUserRedirectFilter extends OncePerRequestFilter {
    private static final AuthenticationTrustResolver TRUST_RESOLVER = new AuthenticationTrustResolverImpl();

    private final RequestMatcher requestMatcher;
    private final Predicate<String> redirectWhen;
    private final String redirectUrl;
    private final String reason;

    /**
     * @param redirectWhen decides by login whether the user must be redirected
     * @param reason       for the log, e.g. "e-mail verification overdue"
     */
    protected AuthenticatedUserRedirectFilter(
            RequestMatcher requestMatcher, Predicate<String> redirectWhen, String redirectUrl, String reason
    ) {
        this.requestMatcher = requestMatcher;
        this.redirectWhen = redirectWhen;
        this.redirectUrl = redirectUrl;
        this.reason = reason;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !requestMatcher.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (TRUST_RESOLVER.isAuthenticated(authentication) && redirectWhen.test(authentication.getName())) {
            log.info("Request of '{}' to {} redirected to {}: {}",
                    authentication.getName(), request.getRequestURI(), redirectUrl, reason);
            beforeRedirect(request, response);
            response.sendRedirect(request.getContextPath() + redirectUrl);
            return;
        }
        chain.doFilter(request, response);
    }

    /**
     * Called just before the redirect, e.g. to remember the request.
     */
    protected void beforeRedirect(HttpServletRequest request, HttpServletResponse response) {
    }
}
