package sekankodev.pl.sekankoauth.web;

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
import sekankodev.pl.sekankoauth.admin.AdminUserService;
import sekankodev.pl.sekankoauth.admin.AdminUserService.BlockResult;

import java.time.ZoneId;
import java.util.Optional;
import java.util.UUID;

/**
 * Admin user list with blocking ({@code /admin/**} requires the admin role, see SecurityConfig).
 * Actions redirect back to the list with the same search (Post/Redirect/Get).
 */
@Controller
@RequiredArgsConstructor
public class AdminUsersViewController {
    static final String USERS_URL = "/admin/users";

    private final AdminUserService adminUserService;

    @Value("${sekanko.mail.time-zone}")
    private ZoneId timeZone;

    @GetMapping(USERS_URL)
    public String users(@RequestParam(name = "q", required = false) String query, Model model) {
        model.addAttribute("users", adminUserService.search(query));
        model.addAttribute("query", query);
        model.addAttribute("timeZone", timeZone);
        return "admin-users";
    }

    @PostMapping(USERS_URL + "/{id}/block")
    public String block(@PathVariable UUID id, @RequestParam(name = "q", required = false) String query,
                        Authentication authentication, RedirectAttributes redirectAttributes) {
        BlockResult result = adminUserService.block(id, authentication.getName());
        flash(redirectAttributes, result, "admin.users.blocked");
        return redirectToList(query);
    }

    @PostMapping(USERS_URL + "/{id}/unblock")
    public String unblock(@PathVariable UUID id, @RequestParam(name = "q", required = false) String query,
                          Authentication authentication, RedirectAttributes redirectAttributes) {
        BlockResult result = adminUserService.unblock(id, authentication.getName());
        flash(redirectAttributes, result, "admin.users.unblocked");
        return redirectToList(query);
    }

    private static void flash(RedirectAttributes redirectAttributes, BlockResult result, String successMessage) {
        redirectAttributes.addFlashAttribute("adminMessage", switch (result) {
            case CHANGED -> successMessage;
            case NOT_FOUND -> "admin.users.notFound";
            case ADMIN_ACCOUNT -> "admin.users.adminAccount";
        });
        redirectAttributes.addFlashAttribute("adminSuccess", result == BlockResult.CHANGED);
    }

    private static String redirectToList(String query) {
        return "redirect:" + UriComponentsBuilder.fromPath(USERS_URL)
                .queryParamIfPresent("q", Optional.ofNullable(query).filter(q -> !q.isBlank()))
                .encode()
                .toUriString();
    }
}
