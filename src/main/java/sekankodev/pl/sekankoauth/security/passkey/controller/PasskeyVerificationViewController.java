package sekankodev.pl.sekankoauth.security.passkey.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import sekankodev.pl.sekankoauth.security.config.SecurityConfig;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;

/**
 * The second factor of the admin panel: a logged-in administrator confirms a passkey here (static/js/passkey.js,
 * Spring Security's {@code /webauthn/authenticate/options} and {@code /login/webauthn}) and is sent back to the admin
 * page that asked for it. Without a passkey the page points to the account page, where one is added.
 */
@Controller
@RequiredArgsConstructor
public class PasskeyVerificationViewController {
    private final PasskeyService passkeyService;

    @GetMapping(SecurityConfig.PASSKEY_PAGE)
    public String passkeyPage(Authentication authentication, Model model) {
        model.addAttribute("hasPasskeys", passkeyService.hasPasskeys(authentication.getName()));
        return "auth/login-passkey";
    }
}
