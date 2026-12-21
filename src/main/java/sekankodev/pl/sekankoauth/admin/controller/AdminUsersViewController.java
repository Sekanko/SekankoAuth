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
import org.springframework.web.util.UriComponentsBuilder;
import sekankodev.pl.sekankoauth.admin.service.AdminUserService.BlockResult;
import sekankodev.pl.sekankoauth.admin.service.AdminUserService;

import java.time.ZoneId;
import java.util.Optional;
import java.util.UUID;

/**
 * Admin user list with blocking ({@code /admin/**} requires the admin role, see SecurityConfig).
 * Actions redirect back to the list with the same search, or to the account page when they started there
 * (Post/Redirect/Get).
 */
@Controller
@RequiredArgsConstructor
public class AdminUsersViewController {
    static final String USERS_URL = "/admin/users";
    /**
     * Value of {@code returnTo} for actions started on the page of one account; any other value means the list.
     */
    static final String RETURN_TO_DETAIL = "detail";

    private final AdminUserService adminUserService;

    @Value("${sekanko.mail.time-zone}")
    private ZoneId timeZone;

    @GetMapping(USERS_URL)
    public String users(@RequestParam(name = "q", required = false) String query, Model model) {
        model.addAttribute("users", adminUserService.search(query));
        model.addAttribute("query", query);
        model.addAttribute("timeZone", timeZone);
        return "admin/users";
    }

    @PostMapping(USERS_URL + "/{id}/block")
    public String block(@PathVariable UUID id, @RequestParam(name = "reason", required = false) String reason,
                        @RequestParam(name = "q", required = false) String query,
                        @RequestParam(name = "returnTo", required = false) String returnTo,
                        Authentication authentication, RedirectAttributes redirectAttributes) {
        BlockResult result = adminUserService.block(id, authentication.getName(), reason);
        flash(redirectAttributes, result, "admin.users.blocked");
        return redirect(id, query, returnTo);
    }

    @PostMapping(USERS_URL + "/{id}/unblock")
    public String unblock(@PathVariable UUID id, @RequestParam(name = "q", required = false) String query,
                          @RequestParam(name = "returnTo", required = false) String returnTo,
                          Authentication authentication, RedirectAttributes redirectAttributes) {
        BlockResult result = adminUserService.unblock(id, authentication.getName());
        flash(redirectAttributes, result, "admin.users.unblocked");
        return redirect(id, query, returnTo);
    }

    private static void flash(RedirectAttributes redirectAttributes, BlockResult result, String successMessage) {
        redirectAttributes.addFlashAttribute("adminMessage", switch (result) {
            case CHANGED -> successMessage;
            case NOT_FOUND -> "admin.users.notFound";
            case ADMIN_ACCOUNT -> "admin.users.adminAccount";
            case REASON_REQUIRED -> "admin.users.reasonRequired";
            case REASON_TOO_LONG -> "admin.users.reasonTooLong";
        });
        redirectAttributes.addFlashAttribute("adminSuccess", result == BlockResult.CHANGED);
    }

    /**
     * Back to the page the action came from: the account page only for the fixed {@link #RETURN_TO_DETAIL}, so the
     * parameter cannot redirect anywhere else.
     */
    private static String redirect(UUID id, String query, String returnTo) {
        return RETURN_TO_DETAIL.equals(returnTo) ? "redirect:" + USERS_URL + "/" + id : redirectToList(query);
    }

    private static String redirectToList(String query) {
        return "redirect:" + UriComponentsBuilder.fromPath(USERS_URL)
                .queryParamIfPresent("q", Optional.ofNullable(query).filter(q -> !q.isBlank()))
                .encode()
                .toUriString();
    }
}
