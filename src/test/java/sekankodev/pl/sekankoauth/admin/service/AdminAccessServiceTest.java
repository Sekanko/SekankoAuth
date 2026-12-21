package sekankodev.pl.sekankoauth.admin.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.admin.service.AdminAccessService.AccessResult;
import sekankodev.pl.sekankoauth.admin.service.AdminAccessService.ResetResult;
import sekankodev.pl.sekankoauth.authserver.service.ClientAccessService;
import sekankodev.pl.sekankoauth.passwordreset.PasswordResetService;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService;
import sekankodev.pl.sekankoauth.user.service.PasswordChangeService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AdminAccessServiceTest {
    private static final UUID USER_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");

    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private UserSessionService userSessionService;
    @Mock
    private ClientAccessService clientAccessService;
    @Mock
    private PasswordResetService passwordResetService;
    @Mock
    private PasswordChangeService passwordChangeService;

    @InjectMocks
    private AdminAccessService service;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(service, "adminRole", "ROLE_ADMIN");
    }

    private SekankoUser admin(String login) {
        Role role = new Role();
        role.setName("ROLE_ADMIN");
        return user("a@x.pl", true).setLogin(login).setRoles(Set.of(role));
    }

    private SekankoUser user(String email, boolean verified) {
        return new SekankoUser().setId(USER_ID).setLogin("johnny").setUsername("Johnny").setEmail(email).setEmailVerified(verified);
    }

    @Nested
    class LogoutEverywhere {

        @Test
        void logsOutTheAccountOnBehalfOfTheAdmin() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(null, false)));

            assertThat(service.logoutEverywhere(USER_ID, "root")).isEqualTo(AccessResult.DONE);

            verify(userSessionService).logoutEverywhere("johnny", "root");
        }

        @Test
        void refusesAnotherAdministrator() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(admin("boss")));

            assertThat(service.logoutEverywhere(USER_ID, "root")).isEqualTo(AccessResult.ADMIN_ACCOUNT);

            verifyNoInteractions(userSessionService);
        }

        @Test
        void allowsAdministratorOnOwnAccount() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(admin("root")));

            assertThat(service.logoutEverywhere(USER_ID, "ROOT")).isEqualTo(AccessResult.DONE);
        }

        @Test
        void reportsUnknownUser() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.empty());

            assertThat(service.logoutEverywhere(USER_ID, "root")).isEqualTo(AccessResult.USER_NOT_FOUND);

            verifyNoInteractions(userSessionService);
        }
    }

    @Nested
    class RevokeClientAccess {

        @Test
        void revokesTheAppOfTheAccount() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(null, false)));
            when(clientAccessService.revoke("johnny", "hub")).thenReturn(true);

            assertThat(service.revokeClientAccess(USER_ID, "hub", "root")).isEqualTo(AccessResult.DONE);
        }

        @Test
        void reportsUnknownClient() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(null, false)));
            when(clientAccessService.revoke("johnny", "nope")).thenReturn(false);

            assertThat(service.revokeClientAccess(USER_ID, "nope", "root")).isEqualTo(AccessResult.CLIENT_NOT_FOUND);
        }

        @Test
        void refusesAnotherAdministrator() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(admin("boss")));

            assertThat(service.revokeClientAccess(USER_ID, "hub", "root")).isEqualTo(AccessResult.ADMIN_ACCOUNT);

            verifyNoInteractions(clientAccessService);
        }

        @Test
        void reportsUnknownUser() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.empty());

            assertThat(service.revokeClientAccess(USER_ID, "hub", "root")).isEqualTo(AccessResult.USER_NOT_FOUND);

            verifyNoInteractions(clientAccessService);
        }
    }

    @Nested
    class ForcePasswordReset {

        @Test
        void logsOutSendsResetLinkAndInvalidatesThePassword() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user("j@x.pl", true)));
            when(passwordResetService.sendReset("j@x.pl")).thenReturn(true);

            assertThat(service.forcePasswordReset(USER_ID, "root")).isEqualTo(ResetResult.MAIL_SENT);

            verify(userSessionService).logoutEverywhere("johnny", "root, forced password reset");
            verify(passwordChangeService).invalidatePassword("johnny", "root");
        }

        @Test
        void keepsThePasswordWhenNoMailWentOut() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user("j@x.pl", true)));
            when(passwordResetService.sendReset("j@x.pl")).thenReturn(false);

            assertThat(service.forcePasswordReset(USER_ID, "root")).isEqualTo(ResetResult.MAIL_NOT_SENT);

            verifyNoInteractions(passwordChangeService);
        }

        @Test
        void onlyLogsOutAccountWithoutVerifiedAddressAndKeepsThePassword() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user("j@x.pl", false)));

            assertThat(service.forcePasswordReset(USER_ID, "root")).isEqualTo(ResetResult.NO_VERIFIED_EMAIL);

            verify(userSessionService).logoutEverywhere("johnny", "root, forced password reset");
            verifyNoInteractions(passwordResetService, passwordChangeService);
        }

        @Test
        void refusesAnotherAdministrator() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(admin("boss")));

            assertThat(service.forcePasswordReset(USER_ID, "root")).isEqualTo(ResetResult.ADMIN_ACCOUNT);

            verifyNoInteractions(userSessionService, passwordResetService, passwordChangeService);
        }

        @Test
        void reportsUnknownUser() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.empty());

            assertThat(service.forcePasswordReset(USER_ID, "root")).isEqualTo(ResetResult.USER_NOT_FOUND);

            verifyNoInteractions(userSessionService, passwordResetService, passwordChangeService);
        }
    }
}
