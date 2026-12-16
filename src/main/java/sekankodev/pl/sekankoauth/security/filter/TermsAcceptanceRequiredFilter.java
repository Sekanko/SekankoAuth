package sekankodev.pl.sekankoauth.security.filter;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.util.matcher.RequestMatcher;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;

/**
 * Sends a logged-in user who has not accepted the current terms to the acceptance page before the protected pages
 * (the OAuth2 authorization endpoint, the account page). A request for the authorization endpoint is saved first
 * (the {@link RequestCache} keeps only those), so accepting the terms continues the login of the client application.
 * For the account pages the cache ignores the request, so passing it there is harmless; it matters only in the
 * authorization server chain.
 */
public class TermsAcceptanceRequiredFilter extends AuthenticatedUserRedirectFilter {
    public static final String REDIRECT_URL = "/terms/accept";

    private final RequestCache requestCache;

    public TermsAcceptanceRequiredFilter(RequestMatcher protectedRequests, UserQueryService userQueryService,
                                         RequestCache requestCache) {
        super(protectedRequests, userQueryService::isTermsAcceptanceRequired, REDIRECT_URL, "current terms not accepted");
        this.requestCache = requestCache;
    }

    @Override
    protected void beforeRedirect(HttpServletRequest request, HttpServletResponse response) {
        requestCache.saveRequest(request, response);
    }
}
