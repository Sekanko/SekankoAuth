package sekankodev.pl.sekankoauth.security.passkey;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.event.RoleRevokedEvent;

import java.util.UUID;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class PasskeyCleanupListenerTest {
    @Mock
    private PasskeyService passkeyService;

    @InjectMocks
    private PasskeyCleanupListener listener;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(listener, "adminRole", "ROLE_ADMIN");
    }

    @Nested
    class OnAccountDeleted {

        @Test
        void deletesPasskeysOfDeletedAccount() {
            listener.onAccountDeleted(new AccountDeletedEvent(UUID.randomUUID(), "johnny", "j@x.pl", "Johnny", null, null));

            verify(passkeyService).deleteAll("johnny");
        }
    }

    @Nested
    class OnRoleRevoked {

        @Test
        void deletesPasskeysWhenTheAdminRoleIsRevoked() {
            listener.onRoleRevoked(new RoleRevokedEvent("johnny", "ROLE_ADMIN", "boss"));

            verify(passkeyService).deleteAll("johnny");
        }

        @Test
        void keepsPasskeysWhenAnotherRoleIsRevoked() {
            listener.onRoleRevoked(new RoleRevokedEvent("johnny", "ROLE_TESTER", "boss"));

            verifyNoInteractions(passkeyService);
        }
    }
}
