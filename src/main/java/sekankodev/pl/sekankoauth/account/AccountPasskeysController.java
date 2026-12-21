package sekankodev.pl.sekankoauth.account;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;

/**
 * Removing a passkey (the list on the account page). Adding one goes through Spring Security's
 * {@code /webauthn/register} endpoints (static/js/passkey.js). Both need the administrator role and, once the account
 * has a passkey, a passkey confirmed in this session
 * ({@link sekankodev.pl.sekankoauth.security.passkey.config.PasskeyManagementAuthorizationManager}).
 */
@Controller
@RequiredArgsConstructor
public class AccountPasskeysController {
    static final String DELETE_PASSKEY_URL = AccountViewController.ACCOUNT_URL + "/passkeys/{id}/delete";

    private final PasskeyService passkeyService;

    @PostMapping(DELETE_PASSKEY_URL)
    public String deletePasskey(Authentication authentication, @PathVariable String id, RedirectAttributes redirectAttributes) {
        boolean removed = passkeyService.delete(authentication.getName(), id);
        redirectAttributes.addFlashAttribute("accountMessage",
                removed ? "account.passkeys.removed" : "account.passkeys.removeFailed");
        redirectAttributes.addFlashAttribute("accountSuccess", removed);
        return "redirect:" + AccountViewController.ACCOUNT_URL;
    }
}
