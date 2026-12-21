package sekankodev.pl.sekankoauth.security.session.filter;

import jakarta.servlet.ServletException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import sekankodev.pl.sekankoauth.security.session.service.SessionDeviceRegistry;

import java.io.IOException;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SessionDeviceFilterTest {
    private final SessionDeviceRegistry registry = new SessionDeviceRegistry();
    private final SessionDeviceFilter filter = new SessionDeviceFilter(registry);
    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final MockFilterChain chain = new MockFilterChain();

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    private void run() throws ServletException, IOException {
        filter.doFilter(request, new MockHttpServletResponse(), chain);
    }

    @Test
    void recordsDeviceOfLoggedInSession() throws Exception {
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);
        request.addHeader("User-Agent", "Firefox/120");
        request.setRemoteAddr("10.0.0.7");
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of()));

        run();

        assertThat(registry.find(session.getId())).contains(new SessionDeviceRegistry.Device("Firefox/120", "10.0.0.7"));
        assertThat(chain.getRequest()).isSameAs(request);
    }

    @Test
    void ignoresRequestWithoutSession() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of()));

        run();

        assertThat(request.getSession(false)).isNull();
        assertThat(chain.getRequest()).isSameAs(request);
    }

    @Test
    void ignoresRequestWithoutLogin() throws Exception {
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);

        run();

        assertThat(registry.find(session.getId())).isEmpty();
        assertThat(chain.getRequest()).isSameAs(request);
    }

    @Test
    void ignoresAnonymousUser() throws Exception {
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);
        SecurityContextHolder.getContext().setAuthentication(
                new AnonymousAuthenticationToken("key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));

        run();

        assertThat(registry.find(session.getId())).isEmpty();
    }
}
