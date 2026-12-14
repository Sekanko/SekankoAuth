package sekankodev.pl.sekankoauth.web;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService.ResendResult;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService;
import sekankodev.pl.sekankoauth.user.UserQueryService;
import sekankodev.pl.sekankoauth.user.dto.AccountSummary;

/**
 * Landing page for a logged-in user who did not come from a client application.
 */
@Controller
@RequiredArgsConstructor
public class AccountViewController {
    static final String ACCOUNT_URL = "/account";
    static final String RESEND_VERIFICATION_URL = ACCOUNT_URL + "/verification-email";

    private final UserQueryService userQueryService;
    private final EmailVerificationService emailVerificationService;

    @GetMapping(ACCOUNT_URL)
    public String account(Authentication authentication, Model model) {
        AccountSummary account = userQueryService.getAccountSummary(authentication.getName());
        model.addAttribute("displayName", account.displayName());
        model.addAttribute("unverifiedEmail", account.unverifiedEmail());
        return "account";
    }

    /**
     * Post/Redirect/Get: the result is passed as a flash attribute, so refreshing the page does not resend the e-mail.
     */
    @PostMapping(RESEND_VERIFICATION_URL)
    public String resendVerificationEmail(Authentication authentication, RedirectAttributes redirectAttributes) {
        ResendResult result = emailVerificationService.resend(authentication.getName());
        redirectAttributes.addFlashAttribute("verificationMessage", switch (result) {
            case SENT -> "account.verification.sent";
            case NOT_NEEDED -> "account.verification.notNeeded";
            case TOO_SOON -> "account.verification.tooSoon";
            case FAILED -> "account.verification.failed";
        });
        redirectAttributes.addFlashAttribute("verificationSuccess", result == ResendResult.SENT);
        return "redirect:" + ACCOUNT_URL;
    }
}
