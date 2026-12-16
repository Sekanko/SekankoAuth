package sekankodev.pl.sekankoauth.discord.model;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import sekankodev.pl.sekankoauth.discord.service.DiscordOAuth2Service;

import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Marks in the session that the next Discord login should link the Discord account to the logged-in local account
 * instead of logging into the account linked to Discord. Started by a POST from /account (CSRF-protected), used by
 * {@link DiscordOAuth2Service} and removed by the success/failure handler. Someone else's Discord account cannot be
 * slipped in: Spring checks the OAuth2 {@code state} saved in the same session.
 */
public final class DiscordLinkRequest {
    static final String SESSION_ATTRIBUTE = DiscordLinkRequest.class.getName();
    private static final Duration TTL = Duration.ofMinutes(10);
    private static final AuthenticationTrustResolver TRUST_RESOLVER = new AuthenticationTrustResolverImpl();

    private record Pending(String login, Instant expiresAt) implements Serializable {
    }

    private DiscordLinkRequest() {
    }

    public static void start(HttpServletRequest request, String login) {
        request.getSession().setAttribute(SESSION_ATTRIBUTE, new Pending(login, Instant.now().plus(TTL)));
    }

    /**
     * The login to link in the current request: only when a link request is pending and was started
     * by the user who is still logged in. Empty outside of an HTTP request.
     */
    public static Optional<String> loginToLink() {
        if (!(RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes)) {
            return Optional.empty();
        }
        Authentication current = SecurityContextHolder.getContext().getAuthentication();
        if (!TRUST_RESOLVER.isAuthenticated(current)) {
            return Optional.empty();
        }
        return pending(attributes.getRequest())
                .map(Pending::login)
                .filter(login -> login.equals(current.getName()));
    }

    /**
     * Removes the link request from the session.
     *
     * @return {@code true} if one was pending (not expired)
     */
    public static boolean finish(HttpServletRequest request) {
        boolean pending = pending(request).isPresent();
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.removeAttribute(SESSION_ATTRIBUTE);
        }
        return pending;
    }

    private static Optional<Pending> pending(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session == null || !(session.getAttribute(SESSION_ATTRIBUTE) instanceof Pending pending)) {
            return Optional.empty();
        }
        return pending.expiresAt().isAfter(Instant.now()) ? Optional.of(pending) : Optional.empty();
    }
}
