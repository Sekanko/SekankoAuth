package sekankodev.pl.sekankoauth.security.session.service;

import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.stereotype.Service;
import sekankodev.pl.sekankoauth.security.session.event.SessionsRevokedEvent;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;

/**
 * The login sessions of an account (account page, administrator's user page): a list, logging out the other
 * sessions and logging out everywhere. Session ids never leave this class: they are the credentials of the sessions,
 * so the page only gets a description of each and whether it is the session of the current request.
 * Sessions are kept in memory, see {@link AccessRevoker}.
 */
@Service
@RequiredArgsConstructor
public class UserSessionService {
    /**
     * @param device {@code null} when the session started before the device was recorded (e.g. before a restart)
     * @param ip     as above
     */
    public record UserSession(String device, String ip, Instant lastRequest, boolean current) {
    }

    private final AccessRevoker accessRevoker;
    private final SessionDeviceRegistry deviceRegistry;
    private final ApplicationEventPublisher eventPublisher;

    /**
     * Most recently used first.
     */
    public List<UserSession> list(String login) {
        String currentSessionId = AccessRevoker.currentSessionId();
        return accessRevoker.activeSessions(login).stream()
                .sorted(Comparator.comparing(SessionInformation::getLastRequest).reversed())
                .map(session -> toUserSession(session, session.getSessionId().equals(currentSessionId)))
                .toList();
    }

    /**
     * Expires every session of the account except the one of the current request.
     *
     * @return the number of sessions logged out
     */
    public int logoutOthers(String login) {
        int expired = accessRevoker.expireSessions(login, AccessRevoker.currentSessionId());
        eventPublisher.publishEvent(new SessionsRevokedEvent(login, "other sessions: " + expired, login));
        return expired;
    }

    /**
     * Expires every session, the current one included (the caller logs the current request out), and removes the
     * authorizations of client applications, so they cannot refresh their tokens either.
     *
     * @param actor who did it: the user itself or an administrator
     */
    public void logoutEverywhere(String login, String actor) {
        accessRevoker.revoke(login, null);
        eventPublisher.publishEvent(new SessionsRevokedEvent(login, "everywhere", actor));
    }

    private UserSession toUserSession(SessionInformation session, boolean current) {
        SessionDeviceRegistry.Device device = deviceRegistry.find(session.getSessionId()).orElse(null);
        return new UserSession(
                device == null ? null : UserAgents.describe(device.userAgent()),
                device == null ? null : device.ip(),
                session.getLastRequest().toInstant(),
                current);
    }
}
