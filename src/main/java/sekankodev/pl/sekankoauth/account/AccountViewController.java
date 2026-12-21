package sekankodev.pl.sekankoauth.account;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.propertyeditors.StringTrimmerEditor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.WebDataBinder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.InitBinder;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import sekankodev.pl.sekankoauth.discord.service.DiscordAccountService;
import sekankodev.pl.sekankoauth.discord.model.DiscordLinkRequest;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService.EmailChangeResult;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService.ResendResult;
import sekankodev.pl.sekankoauth.emailverification.dto.ChangeEmailForm;
import sekankodev.pl.sekankoauth.legal.TermsAcceptanceViewController;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;
import sekankodev.pl.sekankoauth.security.ratelimit.PasswordCheckLimiter;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService;
import sekankodev.pl.sekankoauth.user.service.AccountDeletionService;
import sekankodev.pl.sekankoauth.user.service.AccountDeletionService.DeletionResult;
import sekankodev.pl.sekankoauth.user.service.PasswordChangeService;
import sekankodev.pl.sekankoauth.user.service.PasswordChangeService.PasswordChangeResult;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;
import sekankodev.pl.sekankoauth.user.dto.AccountSummary;
import sekankodev.pl.sekankoauth.user.dto.ChangePasswordForm;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/**
 * Landing page for a logged-in user who did not come from a client application: e-mail verification,
 * e-mail and password change, linking Discord, deleting the account. Connected applications are revoked in
 * {@link AccountAppsController}, sessions in {@link AccountSessionsController}, passkeys (administrators only) in
 * {@link AccountPasskeysController}. Results are passed as flash attributes (Post/Redirect/Get), so refreshing
 * the page does not repeat the action; a form with errors is rendered directly, with the errors next to the fields.
 */
@Controller
@RequiredArgsConstructor
public class AccountViewController {
    public static final String ACCOUNT_URL = "/account";
    static final String RESEND_VERIFICATION_URL = ACCOUNT_URL + "/verification-email";
    static final String CHANGE_PASSWORD_URL = ACCOUNT_URL + "/password";
    static final String CHANGE_EMAIL_URL = ACCOUNT_URL + "/email";
    static final String CANCEL_EMAIL_CHANGE_URL = CHANGE_EMAIL_URL + "/cancel";
    static final String LINK_DISCORD_URL = ACCOUNT_URL + "/discord/link";
    static final String UNLINK_DISCORD_URL = ACCOUNT_URL + "/discord/unlink";
    static final String DELETE_ACCOUNT_URL = ACCOUNT_URL + "/delete";
    static final String DISCORD_AUTHORIZATION_URL = "/oauth2/authorization/discord";

    static final String PASSWORD_FORM = "passwordForm";
    static final String EMAIL_FORM = "emailForm";
    static final String TOO_MANY_PASSWORD_ATTEMPTS = "account.error.tooManyPasswordAttempts";

    private static final String VIEW = "account/account";
    private static final String REDIRECT_TO_ACCOUNT = "redirect:" + ACCOUNT_URL;
    private static final DateTimeFormatter DATE_FORMAT = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm");

    private final UserQueryService userQueryService;
    private final EmailVerificationService emailVerificationService;
    private final PasswordChangeService passwordChangeService;
    private final DiscordAccountService discordAccountService;
    private final AccountDeletionService accountDeletionService;
    private final ConnectedApps connectedApps;
    private final UserSessionService userSessionService;
    private final PasskeyService passkeyService;
    private final PasswordCheckLimiter passwordCheckLimiter;

    @Value("${sekanko.admin.role}")
    private String adminRole;

    @Value("${sekanko.mail.time-zone}")
    private ZoneId timeZone;

    @InitBinder(EMAIL_FORM)
    void trimEmailForm(WebDataBinder binder) {
        binder.registerCustomEditor(String.class, "newEmail", new StringTrimmerEditor(true));
    }

    @GetMapping(ACCOUNT_URL)
    public String account(Authentication authentication, Model model, Locale locale) {
        fillModel(authentication, model, locale);
        return VIEW;
    }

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
        return REDIRECT_TO_ACCOUNT;
    }

    @PostMapping(CHANGE_PASSWORD_URL)
    public String changePassword(
            Authentication authentication,
            @Valid @ModelAttribute(PASSWORD_FORM) ChangePasswordForm form,
            BindingResult bindingResult,
            Model model,
            Locale locale,
            RedirectAttributes redirectAttributes
    ) {
        if (!bindingResult.hasErrors() && passwordCheckLimiter.isBlocked(authentication.getName())) {
            bindingResult.reject(TOO_MANY_PASSWORD_ATTEMPTS);
        } else if (!bindingResult.hasErrors()) {
            PasswordChangeResult result = passwordChangeService.changePassword(
                    authentication.getName(), form.currentPassword(), form.newPassword());
            countPasswordCheck(authentication.getName(), result == PasswordChangeResult.WRONG_PASSWORD,
                    result == PasswordChangeResult.CHANGED);
            switch (result) {
                case CHANGED -> {
                    redirectAttributes.addFlashAttribute("accountMessage", "account.password.changed");
                    redirectAttributes.addFlashAttribute("accountSuccess", true);
                    return REDIRECT_TO_ACCOUNT;
                }
                case WRONG_PASSWORD -> bindingResult.rejectValue("currentPassword", "account.error.wrongPassword");
                case NOT_SUPPORTED -> bindingResult.reject("account.error.notSupported");
            }
        }
        model.addAttribute("openSection", "password");
        fillModel(authentication, model, locale);
        return VIEW;
    }

    @PostMapping(CHANGE_EMAIL_URL)
    public String changeEmail(
            Authentication authentication,
            @Valid @ModelAttribute(EMAIL_FORM) ChangeEmailForm form,
            BindingResult bindingResult,
            Model model,
            Locale locale,
            RedirectAttributes redirectAttributes
    ) {
        if (!bindingResult.hasErrors() && passwordCheckLimiter.isBlocked(authentication.getName())) {
            bindingResult.reject(TOO_MANY_PASSWORD_ATTEMPTS);
        } else if (!bindingResult.hasErrors()) {
            EmailChangeResult result = emailVerificationService.requestEmailChange(
                    authentication.getName(), form.newEmail(), form.currentPassword());
            countPasswordCheck(authentication.getName(), result == EmailChangeResult.WRONG_PASSWORD,
                    result == EmailChangeResult.SENT || result == EmailChangeResult.FAILED);
            switch (result) {
                case SENT -> {
                    redirectAttributes.addFlashAttribute("accountMessage", "account.email.sent");
                    redirectAttributes.addFlashAttribute("accountSuccess", true);
                    return REDIRECT_TO_ACCOUNT;
                }
                case FAILED -> {
                    // the change is saved, the e-mail can be resent with the verification button
                    redirectAttributes.addFlashAttribute("accountMessage", "account.email.failed");
                    redirectAttributes.addFlashAttribute("accountSuccess", false);
                    return REDIRECT_TO_ACCOUNT;
                }
                case WRONG_PASSWORD -> bindingResult.rejectValue("currentPassword", "account.error.wrongPassword");
                case SAME_AS_CURRENT -> bindingResult.rejectValue("newEmail", "account.email.sameAsCurrent");
                case EMAIL_IN_USE -> bindingResult.rejectValue("newEmail", "account.email.inUse");
                case TOO_SOON -> bindingResult.reject("account.verification.tooSoon");
                case NOT_SUPPORTED -> bindingResult.reject("account.error.notSupported");
            }
        }
        model.addAttribute("openSection", "email");
        fillModel(authentication, model, locale);
        return VIEW;
    }

    @PostMapping(CANCEL_EMAIL_CHANGE_URL)
    public String cancelEmailChange(Authentication authentication, RedirectAttributes redirectAttributes) {
        if (emailVerificationService.cancelEmailChange(authentication.getName())) {
            redirectAttributes.addFlashAttribute("accountMessage", "account.email.cancelled");
            redirectAttributes.addFlashAttribute("accountSuccess", true);
        }
        return REDIRECT_TO_ACCOUNT;
    }

    /**
     * Starts a Discord login that links the Discord account to this one; the result comes back to /account
     * as a flash message (set by the Discord login handlers).
     */
    @PostMapping(LINK_DISCORD_URL)
    public String linkDiscord(Authentication authentication, HttpServletRequest request) {
        DiscordLinkRequest.start(request, authentication.getName());
        return "redirect:" + DISCORD_AUTHORIZATION_URL;
    }

    @PostMapping(UNLINK_DISCORD_URL)
    public String unlinkDiscord(Authentication authentication, RedirectAttributes redirectAttributes) {
        if (discordAccountService.unlink(authentication.getName())) {
            redirectAttributes.addFlashAttribute("accountMessage", "account.discord.unlinked");
            redirectAttributes.addFlashAttribute("accountSuccess", true);
        }
        return REDIRECT_TO_ACCOUNT;
    }

    /**
     * Deletes the account and logs out this session (the other sessions are expired by the deletion event).
     * The form is also on the terms acceptance page (the account page is not available there), which a failure
     * returns to ({@code fromTerms}).
     */
    @PostMapping(DELETE_ACCOUNT_URL)
    public String deleteAccount(
            Authentication authentication,
            @RequestParam(required = false) String currentPassword,
            @RequestParam(required = false) String confirmation,
            @RequestParam(defaultValue = "false") boolean fromTerms,
            HttpServletRequest request,
            HttpServletResponse response,
            RedirectAttributes redirectAttributes
    ) {
        DeletionResult result = passwordCheckLimiter.isBlocked(authentication.getName())
                ? null
                : accountDeletionService.deleteAccount(authentication.getName(), currentPassword, confirmation);
        if (result != null) {
            countPasswordCheck(authentication.getName(), result == DeletionResult.WRONG_PASSWORD,
                    result == DeletionResult.DELETED);
        }
        if (result == DeletionResult.DELETED) {
            new SecurityContextLogoutHandler().logout(request, response, authentication);
            return "redirect:/login?deleted";
        }
        redirectAttributes.addFlashAttribute("accountMessage", result == null ? TOO_MANY_PASSWORD_ATTEMPTS : switch (result) {
            case WRONG_PASSWORD -> "account.error.wrongPassword";
            case WRONG_CONFIRMATION -> "account.delete.wrongConfirmation";
            default -> "account.delete.failed";
        });
        redirectAttributes.addFlashAttribute("accountSuccess", false);
        redirectAttributes.addFlashAttribute("openSection", "delete");
        return fromTerms ? "redirect:" + TermsAcceptanceViewController.ACCEPT_URL : REDIRECT_TO_ACCOUNT;
    }

    /**
     * Failed current-password checks count against the limit of the user; a successful one clears it.
     */
    private void countPasswordCheck(String login, boolean wrongPassword, boolean success) {
        if (wrongPassword) {
            passwordCheckLimiter.recordFailure(login);
        } else if (success) {
            passwordCheckLimiter.reset(login);
        }
    }

    /**
     * Forms already in the model (rendered again with errors) are kept.
     */
    private void fillModel(Authentication authentication, Model model, Locale locale) {
        AccountSummary account = userQueryService.getAccountSummary(authentication.getName());
        boolean admin = hasAuthority(authentication, adminRole);
        model.addAttribute("isAdmin", admin);
        if (admin) {
            model.addAttribute("passkeys", passkeyService.list(authentication.getName()));
            model.addAttribute("passkeyConfirmed", hasAuthority(authentication, FactorGrantedAuthority.WEBAUTHN_AUTHORITY));
        }
        model.addAttribute("deletionPhrase", AccountDeletionService.CONFIRMATION_PHRASE);
        model.addAttribute("account", account);
        model.addAttribute("connectedApps", connectedApps.forLogin(authentication.getName(), locale));
        model.addAttribute("sessions", userSessionService.list(authentication.getName()));
        model.addAttribute("timeZone", timeZone);
        model.addAttribute("displayName", account.displayName());
        model.addAttribute("unverifiedEmail", account.unverifiedEmail());
        if (account.verificationDeadline() != null) {
            model.addAttribute("verificationDeadline", DATE_FORMAT.format(account.verificationDeadline().atZone(timeZone)));
        }
        if (!model.containsAttribute(PASSWORD_FORM)) {
            model.addAttribute(PASSWORD_FORM, new ChangePasswordForm(null, null));
        }
        if (!model.containsAttribute(EMAIL_FORM)) {
            model.addAttribute(EMAIL_FORM, new ChangeEmailForm(null, null));
        }
    }

    private static boolean hasAuthority(Authentication authentication, String authority) {
        return authentication.getAuthorities().stream().anyMatch(granted -> authority.equals(granted.getAuthority()));
    }
}
