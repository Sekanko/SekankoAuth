package sekankodev.pl.sekankoauth.web;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.http.HttpMethod;
import org.springframework.ui.ExtendedModelMap;
import sekankodev.pl.sekankoauth.user.TermsAcceptanceService;
import sekankodev.pl.sekankoauth.user.UserQueryService;
import sekankodev.pl.sekankoauth.user.dto.AccountSummary;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TermsAcceptanceViewControllerTest {
    private static final Authentication JOHNNY = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of());

    @Mock
    private UserQueryService userQueryService;
    @Mock
    private TermsAcceptanceService termsAcceptanceService;

    private final RequestCache requestCache = authorizeOnlyCache();
    private final ExtendedModelMap model = new ExtendedModelMap();
    private final MockHttpServletRequest request = new MockHttpServletRequest("POST", "/terms/accept");
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    private TermsAcceptanceViewController controller() {
        return new TermsAcceptanceViewController(userQueryService, termsAcceptanceService, requestCache);
    }

    private static RequestCache authorizeOnlyCache() {
        HttpSessionRequestCache cache = new HttpSessionRequestCache();
        cache.setRequestMatcher(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, "/oauth2/authorize"));
        return cache;
    }

    private void saveAuthorizationRequest() {
        request.setSession(new MockHttpSession());
        MockHttpServletRequest authorize = new MockHttpServletRequest("GET", "/oauth2/authorize");
        authorize.setSession(request.getSession());
        authorize.setQueryString("client_id=hub");
        requestCache.saveRequest(authorize, response);
    }

    private void accountSummary() {
        when(userQueryService.getAccountSummary("johnny")).thenReturn(new AccountSummary("Johnny", null, null, false, "j@x.pl", null, true, false));
    }

    @Nested
    class Page {

        @Test
        void showsAcceptancePageWhenTermsAreNotAccepted() {
            when(userQueryService.isTermsAcceptanceRequired("johnny")).thenReturn(true);
            accountSummary();

            assertThat(controller().page(JOHNNY, model, request, response)).isEqualTo("terms-accept");

            assertThat(model).containsKeys("account", "deletionPhrase");
        }

        @Test
        void goesToAccountWhenTermsAreAlreadyAccepted() {
            when(userQueryService.isTermsAcceptanceRequired("johnny")).thenReturn(false);

            assertThat(controller().page(JOHNNY, model, request, response)).isEqualTo("redirect:/account");
        }
    }

    @Nested
    class Accept {

        @Test
        void asksAgainWithoutCheckbox() {
            accountSummary();

            assertThat(controller().accept(JOHNNY, false, model, request, response)).isEqualTo("terms-accept");

            assertThat(model).containsEntry("acceptanceMissing", true);
            verify(termsAcceptanceService, never()).acceptCurrentTerms(any());
        }

        @Test
        void storesAcceptanceAndGoesToAccount() {
            when(termsAcceptanceService.acceptCurrentTerms("johnny")).thenReturn(true);

            assertThat(controller().accept(JOHNNY, true, model, request, response)).isEqualTo("redirect:/account");
        }

        @Test
        void continuesWithSavedAuthorizationRequest() {
            saveAuthorizationRequest();
            when(termsAcceptanceService.acceptCurrentTerms("johnny")).thenReturn(true);

            assertThat(controller().accept(JOHNNY, true, model, request, response))
                    .startsWith("redirect:")
                    .contains("/oauth2/authorize?client_id=hub&continue");
            // used once
            assertThat(requestCache.getRequest(request, response)).isNull();
        }

        @Test
        void goesToLoginForUnknownUser() {
            when(termsAcceptanceService.acceptCurrentTerms("johnny")).thenReturn(false);

            assertThat(controller().accept(JOHNNY, true, model, request, response)).isEqualTo("redirect:/login");
        }
    }
}
