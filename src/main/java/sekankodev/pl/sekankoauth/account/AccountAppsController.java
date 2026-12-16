package sekankodev.pl.sekankoauth.account;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import sekankodev.pl.sekankoauth.authserver.service.ClientAccessService;

/**
 * Taking back the access of a connected client application (the list on the account page).
 */
@Controller
@RequiredArgsConstructor
public class AccountAppsController {
    static final String REVOKE_APP_URL = AccountViewController.ACCOUNT_URL + "/apps/{clientId}/revoke";

    private final ClientAccessService clientAccessService;

    @PostMapping(REVOKE_APP_URL)
    public String revokeAppAccess(
            Authentication authentication,
            @PathVariable String clientId,
            RedirectAttributes redirectAttributes
    ) {
        boolean revoked = clientAccessService.revoke(authentication.getName(), clientId);
        redirectAttributes.addFlashAttribute("accountMessage",
                revoked ? "account.apps.revoked" : "account.apps.revokeFailed");
        redirectAttributes.addFlashAttribute("accountSuccess", revoked);
        return "redirect:" + AccountViewController.ACCOUNT_URL;
    }
}
