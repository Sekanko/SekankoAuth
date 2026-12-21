package sekankodev.pl.sekankoauth.security.session.listener;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import sekankodev.pl.sekankoauth.role.RoleRevokedEvent;
import sekankodev.pl.sekankoauth.security.session.service.AccessRevoker;
import sekankodev.pl.sekankoauth.user.event.AccountBlockedEvent;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.event.CredentialsChangedEvent;

import java.util.UUID;

import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class AccessRevocationListenerTest {
    @Mock
    private AccessRevoker accessRevoker;

    @InjectMocks
    private AccessRevocationListener listener;

    private String requestSession() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        return session.getId();
    }

    @AfterEach
    void clearRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Nested
    class OnCredentialsChanged {

        @Test
        void keepsTheSessionThatChangedThePassword() {
            String sessionId = requestSession();

            listener.onCredentialsChanged(new CredentialsChangedEvent("johnny", null, "Johnny", false));

            verify(accessRevoker).revoke("johnny", sessionId);
        }

        @Test
        void revokesEverythingWithoutRequest() {
            listener.onCredentialsChanged(new CredentialsChangedEvent("johnny", null, "Johnny", true));

            verify(accessRevoker).revoke("johnny", null);
        }
    }

    @Nested
    class OnAccountBlocked {

        @Test
        void revokesEverythingEvenFromAnAdminRequest() {
            requestSession();

            listener.onAccountBlocked(new AccountBlockedEvent("johnny", null, "Johnny", "spam", "root"));

            verify(accessRevoker).revoke("johnny", null);
        }
    }

    @Nested
    class OnAccountDeleted {

        @Test
        void revokesAndRemovesConsents() {
            listener.onAccountDeleted(new AccountDeletedEvent(UUID.randomUUID(), "johnny", null, "Johnny", null, null));

            verify(accessRevoker).revoke("johnny", null);
            verify(accessRevoker).deleteConsents("johnny");
        }
    }

    @Nested
    class OnRoleRevoked {

        @Test
        void expiresSessionsButKeepsTheOneOfTheRequest() {
            String sessionId = requestSession();

            listener.onRoleRevoked(new RoleRevokedEvent("johnny", "ROLE_ADMIN", "root"));

            verify(accessRevoker).expireSessions("johnny", sessionId);
        }
    }
}
