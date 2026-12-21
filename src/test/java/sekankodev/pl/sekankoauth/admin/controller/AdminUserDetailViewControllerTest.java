package sekankodev.pl.sekankoauth.admin.controller;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import sekankodev.pl.sekankoauth.MessageKeys;
import sekankodev.pl.sekankoauth.account.ConnectedApps;
import sekankodev.pl.sekankoauth.admin.dto.AdminSecurityEventRow;
import sekankodev.pl.sekankoauth.admin.dto.AdminUserRow;
import sekankodev.pl.sekankoauth.admin.service.AdminAccessService.AccessResult;
import sekankodev.pl.sekankoauth.admin.service.AdminAccessService.ResetResult;
import sekankodev.pl.sekankoauth.admin.service.AdminAccessService;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService.RoleOption;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService.RoleResult;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService;
import sekankodev.pl.sekankoauth.admin.service.AdminUserService;
import sekankodev.pl.sekankoauth.audit.model.SecurityEvent;
import sekankodev.pl.sekankoauth.audit.model.SecurityEventType;
import sekankodev.pl.sekankoauth.audit.service.SecurityEventService;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService.UserSession;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService;

import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AdminUserDetailViewControllerTest {
    private static final UUID ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final Authentication ADMIN = UsernamePasswordAuthenticationToken.authenticated("root", null, List.of());
    private static final String DETAIL = "redirect:/admin/users/" + ID;
    private static final AdminUserRow ROW = new AdminUserRow(ID, "johnny", "Johnny", "j@x.pl", true, false, true, false,
            Instant.parse("2026-01-01T10:00:00Z"), null);

    @Mock
    private AdminUserService adminUserService;
    @Mock
    private AdminRoleService adminRoleService;
    @Mock
    private AdminAccessService adminAccessService;
    @Mock
    private UserSessionService userSessionService;
    @Mock
    private ConnectedApps connectedApps;
    @Mock
    private SecurityEventService securityEventService;

    @InjectMocks
    private AdminUserDetailViewController controller;

    private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();

    private void assertFlash(String message, boolean success) {
        assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                .containsEntry("adminMessage", message)
                .containsEntry("adminSuccess", success);
        assertThat(MessageKeys.all()).contains(message);
    }

    @Nested
    class Detail {
        private final ExtendedModelMap model = new ExtendedModelMap();

        @Test
        void fillsTheModelWithEverythingAboutTheAccount() {
            ReflectionTestUtils.setField(controller, "timeZone", ZoneId.of("UTC"));
            List<RoleOption> roles = List.of(new RoleOption("ROLE_USER", true, false));
            List<UserSession> sessions = List.of(new UserSession(null, null, Instant.now(), false));
            List<ConnectedApps.ConnectedApp> apps = List.of();
            Instant at = Instant.parse("2026-12-15T10:00:00Z");
            List<SecurityEvent> events = List.of(new SecurityEvent()
                    .setType(SecurityEventType.ACCOUNT_BLOCKED).setCreatedAt(at).setIp("10.0.0.1").setActor("root").setDetails("reason: spam"));
            when(adminUserService.find(ID)).thenReturn(Optional.of(ROW));
            when(adminRoleService.options(ID, "root")).thenReturn(roles);
            when(userSessionService.list("johnny")).thenReturn(sessions);
            when(connectedApps.forLogin("johnny", Locale.ROOT)).thenReturn(apps);
            when(securityEventService.findForUser(ID, 50)).thenReturn(events);

            assertThat(controller.detail(ID, ADMIN, model, Locale.ROOT, redirectAttributes)).isEqualTo("admin/user");

            assertThat(model)
                    .containsEntry("user", ROW).containsEntry("roles", roles).containsEntry("sessions", sessions)
                    .containsEntry("apps", apps).containsEntry("events", List.of(new AdminSecurityEventRow(at, "ACCOUNT_BLOCKED", "10.0.0.1", "root", "reason: spam"))).containsEntry("timeZone", ZoneId.of("UTC"))
                    .containsEntry("ownAccount", false);
        }

        @Test
        void marksTheOwnAccountOfTheAdministrator() {
            ReflectionTestUtils.setField(controller, "timeZone", ZoneId.of("UTC"));
            when(adminUserService.find(ID)).thenReturn(Optional.of(ROW));

            controller.detail(ID, UsernamePasswordAuthenticationToken.authenticated("Johnny", null, List.of()), model,
                    Locale.ROOT, redirectAttributes);

            assertThat(model).containsEntry("ownAccount", true);
        }

        @Test
        void redirectsToTheListForUnknownAccount() {
            when(adminUserService.find(ID)).thenReturn(Optional.empty());

            assertThat(controller.detail(ID, ADMIN, model, Locale.ROOT, redirectAttributes)).isEqualTo("redirect:/admin/users");

            assertFlash("admin.users.notFound", false);
        }
    }

    @Nested
    class GrantRole {

        @ParameterizedTest
        @CsvSource({
                "CHANGED,        admin.roles.granted,   true",
                "UNCHANGED,      admin.roles.unchanged, false",
                "ROLE_NOT_FOUND, admin.roles.notFound,  false"
        })
        void redirectsBackToThePageWithResultMessage(RoleResult result, String message, boolean success) {
            when(adminRoleService.grant(ID, "ROLE_EDITOR", "root")).thenReturn(result);

            assertThat(controller.grantRole(ID, "ROLE_EDITOR", ADMIN, redirectAttributes)).isEqualTo(DETAIL);

            assertFlash(message, success);
        }

        @Test
        void redirectsToTheListForUnknownAccount() {
            when(adminRoleService.grant(ID, "ROLE_EDITOR", "root")).thenReturn(RoleResult.USER_NOT_FOUND);

            assertThat(controller.grantRole(ID, "ROLE_EDITOR", ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/users");

            assertFlash("admin.users.notFound", false);
        }
    }

    @Nested
    class RevokeRole {

        @ParameterizedTest
        @CsvSource({
                "CHANGED,        admin.roles.revoked,      true",
                "UNCHANGED,      admin.roles.unchanged,    false",
                "ROLE_NOT_FOUND, admin.roles.notFound,     false",
                "BASE_ROLE,      admin.roles.baseRole,     false",
                "OWN_ADMIN_ROLE, admin.roles.ownAdminRole, false",
                "OTHER_ADMIN_ROLE, admin.roles.otherAdminRole, false"
        })
        void redirectsBackToThePageWithResultMessage(RoleResult result, String message, boolean success) {
            when(adminRoleService.revoke(ID, "ROLE_EDITOR", "root")).thenReturn(result);

            assertThat(controller.revokeRole(ID, "ROLE_EDITOR", ADMIN, redirectAttributes)).isEqualTo(DETAIL);

            assertFlash(message, success);
        }

        @Test
        void redirectsToTheListForUnknownAccount() {
            when(adminRoleService.revoke(ID, "ROLE_EDITOR", "root")).thenReturn(RoleResult.USER_NOT_FOUND);

            assertThat(controller.revokeRole(ID, "ROLE_EDITOR", ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/users");
        }
    }

    @Nested
    class LogoutEverywhere {

        @Test
        void redirectsBackWithSuccessMessage() {
            when(adminAccessService.logoutEverywhere(ID, "root")).thenReturn(AccessResult.DONE);

            assertThat(controller.logoutEverywhere(ID, ADMIN, redirectAttributes)).isEqualTo(DETAIL);

            assertFlash("admin.user.loggedOutEverywhere", true);
        }

        @Test
        void redirectsToTheListForUnknownAccount() {
            when(adminAccessService.logoutEverywhere(ID, "root")).thenReturn(AccessResult.USER_NOT_FOUND);

            assertThat(controller.logoutEverywhere(ID, ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/users");
        }
    }

    @Nested
    class RevokeApp {

        @ParameterizedTest
        @CsvSource({
                "DONE,             admin.user.appRevoked,  true",
                "CLIENT_NOT_FOUND, admin.user.appNotFound, false",
                "ADMIN_ACCOUNT,    admin.user.adminAccountAccess, false"
        })
        void redirectsBackWithResultMessage(AccessResult result, String message, boolean success) {
            when(adminAccessService.revokeClientAccess(ID, "hub", "root")).thenReturn(result);

            assertThat(controller.revokeApp(ID, "hub", ADMIN, redirectAttributes)).isEqualTo(DETAIL);

            assertFlash(message, success);
        }
    }

    @Nested
    class ForcePasswordReset {

        @ParameterizedTest
        @CsvSource({
                "MAIL_SENT,         admin.user.resetMailSent,    true",
                "MAIL_NOT_SENT,     admin.user.resetMailNotSent, false",
                "NO_VERIFIED_EMAIL, admin.user.resetNoEmail,     false",
                "ADMIN_ACCOUNT,     admin.user.adminAccountAccess, false"
        })
        void redirectsBackWithResultMessage(ResetResult result, String message, boolean success) {
            when(adminAccessService.forcePasswordReset(ID, "root")).thenReturn(result);

            assertThat(controller.forcePasswordReset(ID, ADMIN, redirectAttributes)).isEqualTo(DETAIL);

            assertFlash(message, success);
        }

        @Test
        void redirectsToTheListForUnknownAccount() {
            when(adminAccessService.forcePasswordReset(ID, "root")).thenReturn(ResetResult.USER_NOT_FOUND);

            assertThat(controller.forcePasswordReset(ID, ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/users");

            assertFlash("admin.users.notFound", false);
        }
    }

    @Nested
    class DeleteAccount {

        @Test
        void deletesAndGoesBackToTheList() {
            when(adminUserService.delete(ID, "root", "johnny", "spam")).thenReturn(AdminUserService.DeleteResult.DELETED);

            assertThat(controller.deleteAccount(ID, "johnny", "spam", ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/users");

            assertFlash("admin.user.deleted", true);
        }

        @Test
        void goesBackToTheListForUnknownAccount() {
            when(adminUserService.delete(ID, "root", "johnny", null)).thenReturn(AdminUserService.DeleteResult.NOT_FOUND);

            assertThat(controller.deleteAccount(ID, "johnny", null, ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/users");

            assertFlash("admin.users.notFound", false);
        }

        @ParameterizedTest
        @CsvSource({
                "OWN_ACCOUNT, admin.user.deleteOwnAccount",
                "ADMIN_ACCOUNT, admin.user.deleteAdminAccount",
                "WRONG_CONFIRMATION, admin.user.deleteWrongConfirmation",
                "REASON_TOO_LONG, admin.user.deleteReasonTooLong"
        })
        void staysOnTheAccountWhenRefused(AdminUserService.DeleteResult result, String message) {
            when(adminUserService.delete(ID, "root", "x", null)).thenReturn(result);

            assertThat(controller.deleteAccount(ID, "x", null, ADMIN, redirectAttributes)).isEqualTo(DETAIL);

            assertFlash(message, false);
        }
    }
}
