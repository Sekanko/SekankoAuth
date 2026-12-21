package sekankodev.pl.sekankoauth.account;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService;

/**
 * Logging out the other sessions of the account, or everywhere (the sessions list on the account page).
 */
@Controller
@RequiredArgsConstructor
public class AccountSessionsController {
    static final String LOGOUT_OTHER_SESSIONS_URL = AccountViewController.ACCOUNT_URL + "/sessions/logout-others";
    static final String LOGOUT_EVERYWHERE_URL = AccountViewController.ACCOUNT_URL + "/sessions/logout-everywhere";

    private final UserSessionService userSessionService;

    @PostMapping(LOGOUT_OTHER_SESSIONS_URL)
    public String logoutOtherSessions(Authentication authentication, RedirectAttributes redirectAttributes) {
        userSessionService.logoutOthers(authentication.getName());
        redirectAttributes.addFlashAttribute("accountMessage", "account.sessions.loggedOutOthers");
        redirectAttributes.addFlashAttribute("accountSuccess", true);
        return "redirect:" + AccountViewController.ACCOUNT_URL;
    }

    /**
     * Ends all sessions and the authorizations of client applications, then this request's session too.
     */
    @PostMapping(LOGOUT_EVERYWHERE_URL)
    public String logoutEverywhere(
            Authentication authentication,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        userSessionService.logoutEverywhere(authentication.getName(), authentication.getName());
        new SecurityContextLogoutHandler().logout(request, response, authentication);
        return "redirect:/login?logout";
    }
}
