package sekankodev.pl.sekankoauth.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.propertyeditors.StringTrimmerEditor;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.WebAttributes;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.WebDataBinder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.InitBinder;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import sekankodev.pl.sekankoauth.account.AccountViewController;
import sekankodev.pl.sekankoauth.user.service.UserRegistrationService;
import sekankodev.pl.sekankoauth.user.dto.RegisterRequest;
import sekankodev.pl.sekankoauth.user.exception.UserAlreadyExistsException;

@Controller
@RequiredArgsConstructor
public class AuthViewController {
    static final String REGISTER_FORM = "registerForm";
    private static final String REDIRECT_TO_ACCOUNT = "redirect:" + AccountViewController.ACCOUNT_URL;
    private static final AuthenticationTrustResolver TRUST_RESOLVER = new AuthenticationTrustResolverImpl();

    private final UserRegistrationService registrationService;

    @InitBinder(REGISTER_FORM)
    void trimRegisterForm(WebDataBinder binder) {
        StringTrimmerEditor trimmer = new StringTrimmerEditor(true);
        for (String field : new String[]{"login", "username", "email"}) {
            binder.registerCustomEditor(String.class, field, trimmer);
        }
    }

    /**
     * Default target after login (form and Discord) when there is no saved OAuth2 authorization request.
     */
    @GetMapping("/")
    public String home(Authentication authentication) {
        return isLoggedIn(authentication) ? REDIRECT_TO_ACCOUNT : "redirect:/login";
    }

    @GetMapping("/login")
    public String loginPage(Authentication authentication, HttpServletRequest request, Model model) {
        if (isLoggedIn(authentication)) {
            return REDIRECT_TO_ACCOUNT;
        }
        if (request.getParameter("error") != null) {
            model.addAttribute("loginError", LoginErrorMessages.resolve(popAuthenticationException(request)));
        }
        return "auth/login";
    }

    @GetMapping("/register")
    public String registerPage(Authentication authentication, Model model) {
        if (isLoggedIn(authentication)) {
            return REDIRECT_TO_ACCOUNT;
        }
        model.addAttribute(REGISTER_FORM, new RegisterRequest(null, null, null, null, false));
        return "auth/register";
    }

    @PostMapping("/register")
    public String register(
            @Valid @ModelAttribute(REGISTER_FORM) RegisterRequest form,
            BindingResult bindingResult
    ) {
        if (bindingResult.hasErrors()) {
            return "auth/register";
        }
        try {
            registrationService.register(form);
        } catch (UserAlreadyExistsException e) {
            bindingResult.reject("register.error.userAlreadyExists", e.getMessage());
            return "auth/register";
        }
        return "redirect:/login?registered";
    }

    private static boolean isLoggedIn(Authentication authentication) {
        return TRUST_RESOLVER.isAuthenticated(authentication);
    }

    /**
     * Reads and removes the exception saved by Spring Security, so the message is shown only once.
     */
    private static AuthenticationException popAuthenticationException(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session == null) {
            return null;
        }
        Object ex = session.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION);
        session.removeAttribute(WebAttributes.AUTHENTICATION_EXCEPTION);
        return ex instanceof AuthenticationException authEx ? authEx : null;
    }
}
