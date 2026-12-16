package sekankodev.pl.sekankoauth.security.filter;

import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class EmailVerificationRequiredFilterTest {
    @Mock
    private UserQueryService userQueryService;

    private final FilterChain chain = mock(FilterChain.class);
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    private EmailVerificationRequiredFilter filter() {
        return new EmailVerificationRequiredFilter("/oauth2/authorize", userQueryService);
    }

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Nested
    class DoFilter {

        @Test
        void redirectsToAccountPageWhenVerificationIsOverdue() throws Exception {
            SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of()));
            when(userQueryService.isEmailVerificationOverdue("johnny")).thenReturn(true);

            filter().doFilter(new MockHttpServletRequest("GET", "/oauth2/authorize"), response, chain);

            assertThat(response.getRedirectedUrl()).isEqualTo(EmailVerificationRequiredFilter.REDIRECT_URL);
        }

        @Test
        void passesWhenVerificationIsNotOverdue() throws Exception {
            SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of()));
            when(userQueryService.isEmailVerificationOverdue("johnny")).thenReturn(false);
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");

            filter().doFilter(request, response, chain);

            verify(chain).doFilter(request, response);
        }

        @Test
        void passesOtherPaths() throws Exception {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/token");

            filter().doFilter(request, response, chain);

            verify(chain).doFilter(request, response);
        }
    }
}
