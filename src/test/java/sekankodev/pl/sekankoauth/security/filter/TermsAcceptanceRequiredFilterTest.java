package sekankodev.pl.sekankoauth.security.filter;

import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpMethod;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TermsAcceptanceRequiredFilterTest {
    @Mock
    private UserQueryService userQueryService;

    private final RequestCache requestCache = authorizeOnlyCache();
    private final FilterChain chain = mock(FilterChain.class);
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    private TermsAcceptanceRequiredFilter filter() {
        return new TermsAcceptanceRequiredFilter(
                PathPatternRequestMatcher.withDefaults().matcher("/oauth2/authorize"), userQueryService, requestCache);
    }

    private static MockHttpServletRequest request(String path) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
        request.setSession(new MockHttpSession());
        return request;
    }

    private static void login(String login) {
        SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
                login, null, List.of()));
    }

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Nested
    class DoFilter {

        @Test
        void redirectsAndSavesTheRequestWhenTermsAreNotAccepted() throws Exception {
            login("johnny");
            when(userQueryService.isTermsAcceptanceRequired("johnny")).thenReturn(true);
            MockHttpServletRequest request = request("/oauth2/authorize");
            request.setQueryString("client_id=hub");

            filter().doFilter(request, response, chain);

            assertThat(response.getRedirectedUrl()).isEqualTo("/terms/accept");
            verify(chain, never()).doFilter(request, response);
            assertThat(requestCache.getRequest(request, response)).isNotNull()
                    .satisfies(saved -> assertThat(saved.getRedirectUrl()).contains("/oauth2/authorize?client_id=hub"));
        }

        @Test
        void passesWhenTermsAreAccepted() throws Exception {
            login("johnny");
            when(userQueryService.isTermsAcceptanceRequired("johnny")).thenReturn(false);
            MockHttpServletRequest request = request("/oauth2/authorize");

            filter().doFilter(request, response, chain);

            verify(chain).doFilter(request, response);
            assertThat(response.getRedirectedUrl()).isNull();
        }

        @Test
        void passesAnonymousRequest() throws Exception {
            SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken(
                    "key", "anonymous", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
            MockHttpServletRequest request = request("/oauth2/authorize");

            filter().doFilter(request, response, chain);

            verify(chain).doFilter(request, response);
            verify(userQueryService, never()).isTermsAcceptanceRequired(org.mockito.ArgumentMatchers.any());
        }

        @Test
        void ignoresOtherPaths() throws Exception {
            login("johnny");
            MockHttpServletRequest request = request("/something-else");

            filter().doFilter(request, response, chain);

            verify(chain).doFilter(request, response);
            verify(userQueryService, never()).isTermsAcceptanceRequired(org.mockito.ArgumentMatchers.any());
        }

        @Test
        void doesNotSaveAccountPageRequests() throws Exception {
            login("johnny");
            when(userQueryService.isTermsAcceptanceRequired("johnny")).thenReturn(true);
            MockHttpServletRequest request = request("/account");
            TermsAcceptanceRequiredFilter accountFilter = new TermsAcceptanceRequiredFilter(
                    PathPatternRequestMatcher.withDefaults().matcher("/account"), userQueryService, requestCache);

            accountFilter.doFilter(request, response, chain);

            assertThat(response.getRedirectedUrl()).isEqualTo("/terms/accept");
            assertThat(requestCache.getRequest(request, response)).isNull();
        }
    }

    /**
     * Same restriction as the application's RequestCache bean: only the authorization request is worth saving.
     */
    private static RequestCache authorizeOnlyCache() {
        HttpSessionRequestCache cache = new HttpSessionRequestCache();
        cache.setRequestMatcher(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, "/oauth2/authorize"));
        return cache;
    }
}
