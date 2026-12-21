package sekankodev.pl.sekankoauth.security.session.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import sekankodev.pl.sekankoauth.security.session.service.SessionDeviceRegistry;

import java.io.IOException;

/**
 * Remembers the device of a logged-in session on its first request ({@link SessionDeviceRegistry}).
 * Session fixation protection gives the session a new id during the login itself, so the id is read on the
 * first request after it (the redirect that follows every login) instead of being tracked through the change.
 * Runs after the security context is loaded; requests without a session or login are ignored.
 */
@RequiredArgsConstructor
public class SessionDeviceFilter extends OncePerRequestFilter {
    private final SessionDeviceRegistry registry;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        HttpSession session = request.getSession(false);
        if (session != null && isLoggedIn(SecurityContextHolder.getContext().getAuthentication())) {
            registry.registerIfAbsent(session.getId(), request.getHeader(HttpHeaders.USER_AGENT), request.getRemoteAddr());
        }
        chain.doFilter(request, response);
    }

    private static boolean isLoggedIn(Authentication authentication) {
        return authentication != null && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken);
    }
}
