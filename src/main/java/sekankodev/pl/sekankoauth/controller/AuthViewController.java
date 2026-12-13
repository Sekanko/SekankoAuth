package sekankodev.pl.sekankoauth.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.propertyeditors.StringTrimmerEditor;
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
import sekankodev.pl.sekankoauth.exceptions.UserAlreadyExistsException;
import sekankodev.pl.sekankoauth.records.RegisterRequest;
import sekankodev.pl.sekankoauth.service.SekankoUserDetailService;

@Controller
@RequiredArgsConstructor
public class AuthViewController {
    static final String REGISTER_FORM = "registerForm";

    private final SekankoUserDetailService userService;

    @InitBinder(REGISTER_FORM)
    void trimRegisterForm(WebDataBinder binder) {
        StringTrimmerEditor trimmer = new StringTrimmerEditor(true);
        for (String field : new String[]{"login", "username", "email"}) {
            binder.registerCustomEditor(String.class, field, trimmer);
        }
    }

    @GetMapping("/")
    public String home() {
        return "redirect:/login";
    }

    @GetMapping("/login")
    public String loginPage(HttpServletRequest request, Model model) {
        if (request.getParameter("error") != null) {
            model.addAttribute("loginError", LoginErrorMessages.resolve(popAuthenticationException(request)));
        }
        return "login";
    }

    @GetMapping("/register")
    public String registerPage(Model model) {
        model.addAttribute(REGISTER_FORM, new RegisterRequest(null, null, null, null));
        return "register";
    }

    @PostMapping("/register")
    public String register(
            @Valid @ModelAttribute(REGISTER_FORM) RegisterRequest form,
            BindingResult bindingResult
    ) {
        if (bindingResult.hasErrors()) {
            return "register";
        }
        try {
            userService.register(form);
        } catch (UserAlreadyExistsException e) {
            bindingResult.reject("register.error.userAlreadyExists", e.getMessage());
            return "register";
        }
        return "redirect:/login?registered";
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
