package sekankodev.pl.sekankoauth.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import sekankodev.pl.sekankoauth.security.TermsAcceptanceRequiredFilter;
import sekankodev.pl.sekankoauth.user.AccountDeletionService;
import sekankodev.pl.sekankoauth.user.TermsAcceptanceService;
import sekankodev.pl.sekankoauth.user.UserQueryService;

/**
 * Acceptance of the current terms by a logged-in user who accepted an older version or none
 * ({@link TermsAcceptanceRequiredFilter} sends the user here). The page also offers what must stay possible without
 * accepting: reading the documents, downloading the data and deleting the account.
 */
@Controller
@RequiredArgsConstructor
public class TermsAcceptanceViewController {
    static final String ACCEPT_URL = TermsAcceptanceRequiredFilter.REDIRECT_URL;

    private static final String VIEW = "terms-accept";
    private static final String DEFAULT_TARGET = "/account";

    private final UserQueryService userQueryService;
    private final TermsAcceptanceService termsAcceptanceService;
    private final RequestCache requestCache;

    @GetMapping(ACCEPT_URL)
    public String page(Authentication authentication, Model model, HttpServletRequest request, HttpServletResponse response) {
        if (!userQueryService.isTermsAcceptanceRequired(authentication.getName())) {
            return continueTo(request, response);
        }
        fillModel(authentication, model);
        return VIEW;
    }

    @PostMapping(ACCEPT_URL)
    public String accept(
            Authentication authentication,
            @RequestParam(defaultValue = "false") boolean accepted,
            Model model,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        if (!accepted) {
            model.addAttribute("acceptanceMissing", true);
            fillModel(authentication, model);
            return VIEW;
        }
        if (!termsAcceptanceService.acceptCurrentTerms(authentication.getName())) {
            return "redirect:/login";
        }
        return continueTo(request, response);
    }

    /**
     * Back to the authorization request that was interrupted by the filter (if any), otherwise to the account page.
     */
    private String continueTo(HttpServletRequest request, HttpServletResponse response) {
        SavedRequest saved = requestCache.getRequest(request, response);
        if (saved == null) {
            return "redirect:" + DEFAULT_TARGET;
        }
        requestCache.removeRequest(request, response);
        return "redirect:" + saved.getRedirectUrl();
    }

    private void fillModel(Authentication authentication, Model model) {
        model.addAttribute("account", userQueryService.getAccountSummary(authentication.getName()));
        model.addAttribute("deletionPhrase", AccountDeletionService.CONFIRMATION_PHRASE);
    }
}
