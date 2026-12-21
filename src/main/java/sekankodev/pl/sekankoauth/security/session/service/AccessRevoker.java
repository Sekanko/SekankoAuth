package sekankodev.pl.sekankoauth.security.session.service;

import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.AuthenticatedPrincipal;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import sekankodev.pl.sekankoauth.security.session.listener.AccessRevocationListener;

import java.security.Principal;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Cuts off access of one account: expires its HTTP sessions (enforced by the ConcurrentSessionFilter of both
 * security filter chains, the session is logged out on its next request) and removes its rows from
 * oauth2_authorization, so client applications can no longer refresh their tokens. Access tokens already issued
 * stay valid until they expire (JWT, checked without the database).
 * <p>
 * Used by {@link AccessRevocationListener} (password change, blocking, deletion), the user's own "log out
 * everywhere" and the administrator's actions. Sessions are kept in memory ({@link SessionRegistry}), so with more
 * than one instance only the sessions of this instance are expired.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AccessRevoker {
    private final SessionRegistry sessionRegistry;
    private final JdbcTemplate jdbcTemplate;

    /**
     * Sessions of the account that were not expired yet.
     */
    public List<SessionInformation> activeSessions(String login) {
        List<SessionInformation> sessions = new ArrayList<>();
        for (Object principal : sessionRegistry.getAllPrincipals()) {
            if (login.equals(name(principal))) {
                sessions.addAll(sessionRegistry.getAllSessions(principal, false));
            }
        }
        return sessions;
    }

    /**
     * @param keepSessionId the session that made the change, not expired; {@code null} expires all
     * @return the number of expired sessions
     */
    public int expireSessions(String login, String keepSessionId) {
        int expired = 0;
        for (SessionInformation session : activeSessions(login)) {
            if (!session.getSessionId().equals(keepSessionId)) {
                session.expireNow();
                expired++;
            }
        }
        return expired;
    }

    /**
     * Sessions and authorizations (refresh tokens of client applications); saved consents stay.
     */
    public void revoke(String login, String keepSessionId) {
        int sessions = expireSessions(login, keepSessionId);
        int authorizations = deleteAuthorizations(login);
        log.info("Access of '{}' revoked: {} sessions expired, {} authorizations removed", login, sessions, authorizations);
    }

    public void deleteConsents(String login) {
        jdbcTemplate.update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", login);
    }

    private int deleteAuthorizations(String login) {
        return jdbcTemplate.update("DELETE FROM oauth2_authorization WHERE principal_name = ?", login);
    }

    /**
     * The session of the request being handled, {@code null} outside of a request or when it has none (never creates one).
     */
    public static String currentSessionId() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes servlet) {
            HttpSession session = servlet.getRequest().getSession(false);
            return session != null ? session.getId() : null;
        }
        return null;
    }

    /**
     * Form logins register a {@link UserDetails}, Discord logins an OAuth2User (an {@link AuthenticatedPrincipal});
     * both are named after the local login.
     */
    private static String name(Object principal) {
        return switch (principal) {
            case UserDetails user -> user.getUsername();
            case AuthenticatedPrincipal p -> p.getName();
            case Principal p -> p.getName();
            default -> Objects.toString(principal);
        };
    }
}
