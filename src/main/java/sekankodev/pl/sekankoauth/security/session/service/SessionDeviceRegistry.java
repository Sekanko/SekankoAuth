package sekankodev.pl.sekankoauth.security.session.service;

import org.apache.commons.lang3.StringUtils;
import org.springframework.context.event.EventListener;
import org.springframework.security.core.session.SessionDestroyedEvent;
import org.springframework.security.core.session.SessionIdChangedEvent;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.security.session.filter.SessionDeviceFilter;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * What the user logged in with: User-Agent and IP address of the first request of every session, kept in memory
 * next to the {@code SessionRegistry} (so, like it, per instance and lost on restart, when the sessions are lost too).
 * Filled by {@link SessionDeviceFilter}, emptied when the session ends.
 */
@Component
public class SessionDeviceRegistry {
    static final int MAX_USER_AGENT = 255;

    public record Device(String userAgent, String ip) {
    }

    private final Map<String, Device> devices = new ConcurrentHashMap<>();

    /**
     * The first call for a session wins: later requests may come from another address (mobile network) and must not
     * rewrite where the session was started.
     */
    public void registerIfAbsent(String sessionId, String userAgent, String ip) {
        devices.putIfAbsent(sessionId, new Device(StringUtils.truncate(userAgent, MAX_USER_AGENT), ip));
    }

    public Optional<Device> find(String sessionId) {
        return Optional.ofNullable(devices.get(sessionId));
    }

    /**
     * Published by {@code HttpSessionEventPublisher} for logouts, timeouts and the session replaced after login.
     */
    @EventListener
    public void onSessionDestroyed(SessionDestroyedEvent event) {
        devices.remove(event.getId());
    }

    /**
     * Session fixation protection changes the id of the session after login; the device stays with the session.
     */
    @EventListener
    public void onSessionIdChanged(SessionIdChangedEvent event) {
        Device device = devices.remove(event.getOldSessionId());
        if (device != null) {
            devices.put(event.getNewSessionId(), device);
        }
    }
}
