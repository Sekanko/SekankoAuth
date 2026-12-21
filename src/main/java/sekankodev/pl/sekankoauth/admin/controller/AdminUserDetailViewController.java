package sekankodev.pl.sekankoauth.admin.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import sekankodev.pl.sekankoauth.account.ConnectedApps;
import sekankodev.pl.sekankoauth.admin.dto.AdminSecurityEventRow;
import sekankodev.pl.sekankoauth.admin.dto.AdminUserRow;
import sekankodev.pl.sekankoauth.admin.service.AdminAccessService.AccessResult;
import sekankodev.pl.sekankoauth.admin.service.AdminAccessService.ResetResult;
import sekankodev.pl.sekankoauth.admin.service.AdminAccessService;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService.RoleResult;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService;
import sekankodev.pl.sekankoauth.admin.service.AdminUserService.DeleteResult;
import sekankodev.pl.sekankoauth.admin.service.AdminUserService;
import sekankodev.pl.sekankoauth.audit.service.SecurityEventService;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService;

import java.time.ZoneId;
import java.util.Locale;
import java.util.UUID;

/**
 * One account in the admin panel ({@code /admin/**} requires the admin role, see SecurityConfig): its data, roles,
 * sessions, connected applications and the latest security events, with the actions on them. Actions redirect back to
 * the page with a flash message (Post/Redirect/Get).
 */
@Controller
@RequiredArgsConstructor
public class AdminUserDetailViewController {
    static final String DETAIL_URL = AdminUsersViewController.USERS_URL + "/{id}";
    static final int EVENT_LIMIT = 50;

    private static final String REDIRECT_TO_LIST = "redirect:" + AdminUsersViewController.USERS_URL;

    private final AdminUserService adminUserService;
    private final AdminRoleService adminRoleService;
    private final AdminAccessService adminAccessService;
    private final UserSessionService userSessionService;
    private final ConnectedApps connectedApps;
    private final SecurityEventService securityEventService;

    @Value("${sekanko.mail.time-zone}")
    private ZoneId timeZone;

    @GetMapping(DETAIL_URL)
    public String detail(@PathVariable UUID id, Authentication authentication, Model model, Locale locale,
                         RedirectAttributes redirectAttributes) {
        AdminUserRow user = adminUserService.find(id).orElse(null);
        if (user == null) {
            flash(redirectAttributes, "admin.users.notFound", false);
            return REDIRECT_TO_LIST;
        }
        model.addAttribute("user", user);
        model.addAttribute("ownAccount", user.login().equalsIgnoreCase(authentication.getName()));
        model.addAttribute("roles", adminRoleService.options(id, authentication.getName()));
        model.addAttribute("sessions", userSessionService.list(user.login()));
        model.addAttribute("apps", connectedApps.forLogin(user.login(), locale));
        model.addAttribute("events", securityEventService.findForUser(id, EVENT_LIMIT).stream()
                .map(event -> new AdminSecurityEventRow(
                        event.getCreatedAt(), event.getType().name(), event.getIp(), event.getActor(), event.getDetails()))
                .toList());
        model.addAttribute("timeZone", timeZone);
        return "admin/user";
    }

    @PostMapping(DETAIL_URL + "/roles/grant")
    public String grantRole(@PathVariable UUID id, @RequestParam String role, Authentication authentication,
                            RedirectAttributes redirectAttributes) {
        return roleResult(id, adminRoleService.grant(id, role, authentication.getName()), "admin.roles.granted", redirectAttributes);
    }

    @PostMapping(DETAIL_URL + "/roles/revoke")
    public String revokeRole(@PathVariable UUID id, @RequestParam String role, Authentication authentication,
                             RedirectAttributes redirectAttributes) {
        return roleResult(id, adminRoleService.revoke(id, role, authentication.getName()), "admin.roles.revoked", redirectAttributes);
    }

    @PostMapping(DETAIL_URL + "/sessions/logout-everywhere")
    public String logoutEverywhere(@PathVariable UUID id, Authentication authentication, RedirectAttributes redirectAttributes) {
        AccessResult result = adminAccessService.logoutEverywhere(id, authentication.getName());
        return accessResult(id, result, "admin.user.loggedOutEverywhere", redirectAttributes);
    }

    @PostMapping(DETAIL_URL + "/apps/{clientId}/revoke")
    public String revokeApp(@PathVariable UUID id, @PathVariable String clientId, Authentication authentication,
                            RedirectAttributes redirectAttributes) {
        AccessResult result = adminAccessService.revokeClientAccess(id, clientId, authentication.getName());
        return accessResult(id, result, "admin.user.appRevoked", redirectAttributes);
    }

    @PostMapping(DETAIL_URL + "/force-password-reset")
    public String forcePasswordReset(@PathVariable UUID id, Authentication authentication, RedirectAttributes redirectAttributes) {
        ResetResult result = adminAccessService.forcePasswordReset(id, authentication.getName());
        if (result == ResetResult.USER_NOT_FOUND) {
            flash(redirectAttributes, "admin.users.notFound", false);
            return REDIRECT_TO_LIST;
        }
        flash(redirectAttributes, switch (result) {
            case MAIL_SENT -> "admin.user.resetMailSent";
            case MAIL_NOT_SENT -> "admin.user.resetMailNotSent";
            case ADMIN_ACCOUNT -> "admin.user.adminAccountAccess";
            default -> "admin.user.resetNoEmail";
        }, result == ResetResult.MAIL_SENT);
        return redirectToDetail(id);
    }

    /**
     * Deleting the account (terms § 5 ust. 3, or a deletion request sent by e-mail): the login typed as confirmation,
     * an optional reason. Back to the list when deleted.
     */
    @PostMapping(DETAIL_URL + "/delete")
    public String deleteAccount(@PathVariable UUID id, @RequestParam(required = false) String confirmation,
                                @RequestParam(required = false) String reason, Authentication authentication,
                                RedirectAttributes redirectAttributes) {
        DeleteResult result = adminUserService.delete(id, authentication.getName(), confirmation, reason);
        if (result == DeleteResult.DELETED || result == DeleteResult.NOT_FOUND) {
            flash(redirectAttributes, result == DeleteResult.DELETED ? "admin.user.deleted" : "admin.users.notFound",
                    result == DeleteResult.DELETED);
            return REDIRECT_TO_LIST;
        }
        flash(redirectAttributes, switch (result) {
            case OWN_ACCOUNT -> "admin.user.deleteOwnAccount";
            case ADMIN_ACCOUNT -> "admin.user.deleteAdminAccount";
            case WRONG_CONFIRMATION -> "admin.user.deleteWrongConfirmation";
            case REASON_TOO_LONG -> "admin.user.deleteReasonTooLong";
            case DELETED, NOT_FOUND -> throw new IllegalStateException("handled above");
        }, false);
        return redirectToDetail(id);
    }

    private String roleResult(UUID id, RoleResult result, String successMessage, RedirectAttributes redirectAttributes) {
        if (result == RoleResult.USER_NOT_FOUND) {
            flash(redirectAttributes, "admin.users.notFound", false);
            return REDIRECT_TO_LIST;
        }
        flash(redirectAttributes, switch (result) {
            case CHANGED -> successMessage;
            case UNCHANGED -> "admin.roles.unchanged";
            case ROLE_NOT_FOUND -> "admin.roles.notFound";
            case BASE_ROLE -> "admin.roles.baseRole";
            case OWN_ADMIN_ROLE -> "admin.roles.ownAdminRole";
            case OTHER_ADMIN_ROLE -> "admin.roles.otherAdminRole";
            case USER_NOT_FOUND -> throw new IllegalStateException("handled above");
        }, result == RoleResult.CHANGED);
        return redirectToDetail(id);
    }

    private String accessResult(UUID id, AccessResult result, String successMessage, RedirectAttributes redirectAttributes) {
        if (result == AccessResult.USER_NOT_FOUND) {
            flash(redirectAttributes, "admin.users.notFound", false);
            return REDIRECT_TO_LIST;
        }
        String message = switch (result) {
            case DONE -> successMessage;
            case ADMIN_ACCOUNT -> "admin.user.adminAccountAccess";
            default -> "admin.user.appNotFound";
        };
        flash(redirectAttributes, message, result == AccessResult.DONE);
        return redirectToDetail(id);
    }

    private static void flash(RedirectAttributes redirectAttributes, String message, boolean success) {
        redirectAttributes.addFlashAttribute("adminMessage", message);
        redirectAttributes.addFlashAttribute("adminSuccess", success);
    }

    private static String redirectToDetail(UUID id) {
        return "redirect:" + AdminUsersViewController.USERS_URL + "/" + id;
    }
}
