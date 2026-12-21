package sekankodev.pl.sekankoauth.security.passkey.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import sekankodev.pl.sekankoauth.security.passkey.repository.PasskeyCredentialRepository;

import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * One public method, so the tests are flat.
 */
@ExtendWith(MockitoExtension.class)
class PasskeyRegistrationGuardFilterTest {
    @Mock
    private AuthorizationManager<HttpServletRequest> authorization;
    @Mock
    private FilterChain chain;

    private final MockHttpServletResponse response = new MockHttpServletResponse();

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    private PasskeyRegistrationGuardFilter filter() {
        return new PasskeyRegistrationGuardFilter(authorization);
    }

    @Test
    void passesRegistrationOptionsRequestOfAllowedUserWithItsAuthentication() throws Exception {
        Authentication johnny = UsernamePasswordAuthenticationToken.authenticated("johnny", null, null);
        SecurityContextHolder.setContext(new SecurityContextImpl(johnny));
        MockHttpServletRequest request = new MockHttpServletRequest("POST", PasskeyRegistrationGuardFilter.REGISTRATION_OPTIONS_URL);
        when(authorization.authorize(any(), any())).thenAnswer(invocation -> {
            Supplier<?> authentication = invocation.getArgument(0);
            return new AuthorizationDecision(authentication.get() == johnny);
        });

        filter().doFilter(request, response, chain);

        verify(chain).doFilter(request, response);
    }

    @Test
    void deniesRegistrationOptionsBeforeSpringCreatesAnything() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", PasskeyRegistrationGuardFilter.REGISTRATION_OPTIONS_URL);
        AuthorizationDecision denied = new AuthorizationDecision(false);
        when(authorization.authorize(any(), any())).thenReturn(denied);

        assertThatThrownBy(() -> filter().doFilter(request, response, chain))
                .isInstanceOfSatisfying(AuthorizationDeniedException.class,
                        e -> assertThat(e.getAuthorizationResult()).isSameAs(denied));
        verify(chain, never()).doFilter(any(), any());
    }

    @Test
    void deniesRegistrationOptionsWhenTheManagerAbstains() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", PasskeyRegistrationGuardFilter.REGISTRATION_OPTIONS_URL);
        when(authorization.authorize(any(), any())).thenReturn(null);

        assertThatThrownBy(() -> filter().doFilter(request, response, chain))
                .isInstanceOf(AuthorizationDeniedException.class);
    }

    @Test
    void ignoresOtherRequests() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", PasskeyRegistrationGuardFilter.REGISTRATION_OPTIONS_URL);

        filter().doFilter(request, response, chain);

        verify(chain).doFilter(request, response);
        verifyNoInteractions(authorization);
    }

    @Test
    void answersInvalidLabelWithBadRequest() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", PasskeyRegistrationGuardFilter.REGISTRATION_URL);
        doThrow(new PasskeyCredentialRepository.InvalidPasskeyLabelException()).when(chain).doFilter(request, response);

        filter().doFilter(request, response, chain);

        assertThat(response.getStatus()).isEqualTo(400);
        verifyNoInteractions(authorization);
    }

    @Test
    void letsOtherRegistrationErrorsThrough() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", PasskeyRegistrationGuardFilter.REGISTRATION_URL);
        IllegalStateException failure = new IllegalStateException("boom");
        doThrow(failure).when(chain).doFilter(request, response);

        assertThatThrownBy(() -> filter().doFilter(request, response, chain)).isSameAs(failure);
    }
}
