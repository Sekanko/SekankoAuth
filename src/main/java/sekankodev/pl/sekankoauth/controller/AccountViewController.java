package sekankodev.pl.sekankoauth.controller;

import org.apache.commons.lang3.StringUtils;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import sekankodev.pl.sekankoauth.records.SekankoUserDetails;

/**
 * Landing page for a logged-in user who did not come from a client application.
 */
@Controller
public class AccountViewController {
    static final String ACCOUNT_URL = "/account";

    @GetMapping(ACCOUNT_URL)
    public String account(Authentication authentication, Model model) {
        model.addAttribute("displayName", displayName(authentication));
        return "account";
    }

    /**
     * Discord accounts have a technical login (discord_&lt;id&gt;), so prefer the Discord display name if present.
     */
    private static String displayName(Authentication authentication) {
        if (authentication.getPrincipal() instanceof SekankoUserDetails user) {
            for (String attribute : new String[]{"global_name", "username"}) {
                if (user.getAttributes().get(attribute) instanceof String value && StringUtils.isNotBlank(value)) {
                    return value;
                }
            }
        }
        return authentication.getName();
    }
}
