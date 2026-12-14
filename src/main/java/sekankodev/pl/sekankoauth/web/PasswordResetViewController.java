package sekankodev.pl.sekankoauth.web;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import sekankodev.pl.sekankoauth.passwordreset.PasswordResetService;
import sekankodev.pl.sekankoauth.passwordreset.PasswordResetTokenService.ResetStatus;
import sekankodev.pl.sekankoauth.passwordreset.dto.ResetPasswordForm;

import static sekankodev.pl.sekankoauth.passwordreset.PasswordResetService.RESET_PATH;

/**
 * "Forgot password" (request the e-mail) and the page the link from the e-mail opens (set a new password).
 * The link (GET) only shows the form; the token is consumed by the POST, so mail scanners that open links
 * cannot use it up.
 */
@Controller
@RequiredArgsConstructor
public class PasswordResetViewController {
    static final String FORGOT_PATH = "/forgot-password";
    static final String RESET_FORM = "resetForm";

    private static final String FORGOT_VIEW = "forgot-password";
    private static final String RESET_VIEW = "reset-password";

    private final PasswordResetService passwordResetService;

    @GetMapping(FORGOT_PATH)
    public String forgotPage() {
        return FORGOT_VIEW;
    }

    /**
     * Always the same answer, whether or not the address belongs to an account (the e-mail is sent asynchronously).
     */
    @PostMapping(FORGOT_PATH)
    public String requestReset(@RequestParam(required = false) String email, RedirectAttributes redirectAttributes) {
        passwordResetService.requestReset(email);
        redirectAttributes.addFlashAttribute("resetRequested", true);
        return "redirect:" + FORGOT_PATH;
    }

    @GetMapping(RESET_PATH)
    public String resetPage(@RequestParam(required = false) String token, Model model) {
        ResetStatus status = passwordResetService.check(token);
        if (status != ResetStatus.RESET) {
            model.addAttribute("resetError", errorMessage(status));
            return RESET_VIEW;
        }
        model.addAttribute(RESET_FORM, new ResetPasswordForm(token, null));
        return RESET_VIEW;
    }

    @PostMapping(RESET_PATH)
    public String resetPassword(
            @Valid @ModelAttribute(RESET_FORM) ResetPasswordForm form,
            BindingResult bindingResult,
            Model model
    ) {
        if (bindingResult.hasErrors()) {
            return RESET_VIEW;
        }
        ResetStatus status = passwordResetService.resetPassword(form.token(), form.password());
        if (status != ResetStatus.RESET) {
            model.addAttribute("resetError", errorMessage(status));
            return RESET_VIEW;
        }
        return "redirect:/login?passwordReset";
    }

    private static String errorMessage(ResetStatus status) {
        return status == ResetStatus.EXPIRED ? "reset.error.expired" : "reset.error.invalid";
    }
}
