package sekankodev.pl.sekankoauth.security.session.service;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.session.SessionDestroyedEvent;
import org.springframework.security.core.session.SessionIdChangedEvent;


import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SessionDeviceRegistryTest {
    private final SessionDeviceRegistry registry = new SessionDeviceRegistry();

    @Nested
    class RegisterIfAbsent {

        @Test
        void storesUserAgentAndIp() {
            registry.registerIfAbsent("s1", "Firefox", "10.0.0.1");

            assertThat(registry.find("s1")).contains(new SessionDeviceRegistry.Device("Firefox", "10.0.0.1"));
        }

        @Test
        void keepsTheFirstDevice() {
            registry.registerIfAbsent("s1", "Firefox", "10.0.0.1");
            registry.registerIfAbsent("s1", "Chrome", "10.0.0.2");

            assertThat(registry.find("s1")).contains(new SessionDeviceRegistry.Device("Firefox", "10.0.0.1"));
        }

        @Test
        void truncatesLongUserAgent() {
            registry.registerIfAbsent("s1", "x".repeat(1000), "10.0.0.1");

            assertThat(registry.find("s1")).get().extracting(SessionDeviceRegistry.Device::userAgent)
                    .asString().hasSize(SessionDeviceRegistry.MAX_USER_AGENT);
        }

        @Test
        void acceptsMissingUserAgent() {
            registry.registerIfAbsent("s1", null, "10.0.0.1");

            assertThat(registry.find("s1")).contains(new SessionDeviceRegistry.Device(null, "10.0.0.1"));
        }
    }

    @Nested
    class Find {

        @Test
        void isEmptyForUnknownSession() {
            assertThat(registry.find("nope")).isEmpty();
        }
    }

    @Nested
    class OnSessionDestroyed {

        @Test
        void forgetsTheSession() {
            registry.registerIfAbsent("s1", "Firefox", "10.0.0.1");
            registry.registerIfAbsent("s2", "Firefox", "10.0.0.1");
            SessionDestroyedEvent event = mock(SessionDestroyedEvent.class);
            when(event.getId()).thenReturn("s1");

            registry.onSessionDestroyed(event);

            assertThat(registry.find("s1")).isEmpty();
            assertThat(registry.find("s2")).isPresent();
        }
    }

    @Nested
    class OnSessionIdChanged {

        @Test
        void movesTheDeviceToTheNewId() {
            registry.registerIfAbsent("old", "Firefox", "10.0.0.1");
            SessionIdChangedEvent event = mock(SessionIdChangedEvent.class);
            when(event.getOldSessionId()).thenReturn("old");
            when(event.getNewSessionId()).thenReturn("new");

            registry.onSessionIdChanged(event);

            assertThat(registry.find("old")).isEmpty();
            assertThat(registry.find("new")).contains(new SessionDeviceRegistry.Device("Firefox", "10.0.0.1"));
        }

        @Test
        void ignoresUnknownSession() {
            SessionIdChangedEvent event = mock(SessionIdChangedEvent.class);
            when(event.getOldSessionId()).thenReturn("old");

            registry.onSessionIdChanged(event);

            assertThat(registry.find("new")).isEmpty();
        }
    }
}
