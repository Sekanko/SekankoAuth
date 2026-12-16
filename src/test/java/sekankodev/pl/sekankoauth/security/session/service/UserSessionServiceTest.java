package sekankodev.pl.sekankoauth.security.session.service;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import sekankodev.pl.sekankoauth.security.session.event.SessionsRevokedEvent;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService.UserSession;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserSessionServiceTest {
    @Mock
    private AccessRevoker accessRevoker;
    @Mock
    private SessionDeviceRegistry deviceRegistry;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @InjectMocks
    private UserSessionService service;

    @AfterEach
    void clearRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    private static SessionInformation session(String id, Instant lastRequest) {
        return new SessionInformation("johnny", id, Date.from(lastRequest));
    }

    private String requestSession() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        return session.getId();
    }

    @Nested
    class ListSessions {

        @Test
        void describesSessionsNewestFirstAndMarksTheCurrentOne() {
            String currentId = requestSession();
            Instant older = Instant.parse("2026-01-01T10:00:00Z");
            Instant newer = Instant.parse("2026-01-02T10:00:00Z");
            when(accessRevoker.activeSessions("johnny")).thenReturn(List.of(session("other", older), session(currentId, newer)));
            when(deviceRegistry.find("other")).thenReturn(Optional.of(
                    new SessionDeviceRegistry.Device("Mozilla/5.0 (Windows NT 10.0) Firefox/120.0", "10.0.0.2")));
            when(deviceRegistry.find(currentId)).thenReturn(Optional.empty());

            List<UserSession> sessions = service.list("johnny");

            assertThat(sessions).containsExactly(
                    new UserSession(null, null, newer, true),
                    new UserSession("Firefox / Windows", "10.0.0.2", older, false));
        }

        @Test
        void marksNoSessionAsCurrentForAnotherAccountsView() {
            requestSession();
            when(accessRevoker.activeSessions("johnny")).thenReturn(List.of(session("s1", Instant.parse("2026-01-01T10:00:00Z"))));
            when(deviceRegistry.find("s1")).thenReturn(Optional.empty());

            assertThat(service.list("johnny")).extracting(UserSession::current).containsExactly(false);
        }

        @Test
        void neverExposesSessionIds() {
            when(accessRevoker.activeSessions("johnny")).thenReturn(List.of(session("secret-id", Instant.now())));
            when(deviceRegistry.find("secret-id")).thenReturn(Optional.empty());

            assertThat(service.list("johnny").toString()).doesNotContain("secret-id");
        }
    }

    @Nested
    class LogoutOthers {

        @Test
        void expiresAllButTheCurrentSessionAndPublishesIt() {
            String currentId = requestSession();
            when(accessRevoker.expireSessions("johnny", currentId)).thenReturn(2);

            assertThat(service.logoutOthers("johnny")).isEqualTo(2);

            verify(eventPublisher).publishEvent(new SessionsRevokedEvent("johnny", "other sessions: 2", "johnny"));
        }
    }

    @Nested
    class LogoutEverywhere {

        @Test
        void revokesAllAccessAndPublishesWhoDidIt() {
            service.logoutEverywhere("johnny", "root");

            verify(accessRevoker).revoke("johnny", null);
            verify(eventPublisher).publishEvent(new SessionsRevokedEvent("johnny", "everywhere", "root"));
        }
    }
}
