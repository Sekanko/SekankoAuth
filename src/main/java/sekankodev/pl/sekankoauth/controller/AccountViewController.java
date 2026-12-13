package sekankodev.pl.sekankoauth.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import sekankodev.pl.sekankoauth.service.SekankoUserDetailService;

/**
 * Landing page for a logged-in user who did not come from a client application.
 */
@Controller
@RequiredArgsConstructor
public class AccountViewController {
    static final String ACCOUNT_URL = "/account";

    private final SekankoUserDetailService userService;

    @GetMapping(ACCOUNT_URL)
    public String account(Authentication authentication, Model model) {
        model.addAttribute("displayName", userService.getDisplayName(authentication.getName()));
        return "account";
    }
}
