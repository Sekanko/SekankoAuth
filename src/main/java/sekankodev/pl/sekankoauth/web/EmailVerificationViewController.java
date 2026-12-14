package sekankodev.pl.sekankoauth.web;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.VerifyStatus;

import static sekankodev.pl.sekankoauth.emailverification.EmailVerificationService.VERIFY_PATH;

/**
 * The link from the e-mail (GET) only shows a confirmation button; the token is consumed by the POST.
 * Mail scanners that open links automatically therefore cannot use up the token.
 */
@Controller
@RequiredArgsConstructor
public class EmailVerificationViewController {
    static final String RESULT_PATH = VERIFY_PATH + "/result";

    private final EmailVerificationService emailVerificationService;

    @GetMapping(VERIFY_PATH)
    public String confirmPage(@RequestParam(required = false) String token, Model model) {
        model.addAttribute("token", token);
        return "verify-email";
    }

    /**
     * Post/Redirect/Get: refreshing the result page does not submit the (already used) token again.
     */
    @PostMapping(VERIFY_PATH)
    public String verify(@RequestParam(required = false) String token, RedirectAttributes redirectAttributes) {
        VerifyStatus status = emailVerificationService.verify(token);
        redirectAttributes.addFlashAttribute("verificationStatus", switch (status) {
            case VERIFIED -> "verify.result.verified";
            case EXPIRED -> "verify.result.expired";
            case INVALID -> "verify.result.invalid";
            case EMAIL_TAKEN -> "verify.result.emailTaken";
        });
        redirectAttributes.addFlashAttribute("verificationSuccess", status == VerifyStatus.VERIFIED);
        return "redirect:" + RESULT_PATH;
    }

    @GetMapping(RESULT_PATH)
    public String result(Model model) {
        if (!model.containsAttribute("verificationStatus")) {
            // opened directly, not after the POST
            return "redirect:/";
        }
        return "verify-email";
    }
}
