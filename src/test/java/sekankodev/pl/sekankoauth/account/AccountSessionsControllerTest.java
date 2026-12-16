package sekankodev.pl.sekankoauth.account;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import sekankodev.pl.sekankoauth.MessageKeys;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class AccountSessionsControllerTest {
    private static final Authentication JOHNNY = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of());

    @Mock
    private UserSessionService userSessionService;

    @InjectMocks
    private AccountSessionsController controller;

    @Nested
    class LogoutOtherSessions {

        @Test
        void logsOutOthersAndRedirectsWithMessage() {
            RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();

            assertThat(controller.logoutOtherSessions(JOHNNY, redirectAttributes)).isEqualTo("redirect:/account");

            verify(userSessionService).logoutOthers("johnny");
            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                    .containsEntry("accountMessage", "account.sessions.loggedOutOthers")
                    .containsEntry("accountSuccess", true);
            assertThat(MessageKeys.all()).contains("account.sessions.loggedOutOthers");
        }
    }

    @Nested
    class LogoutEverywhere {

        @Test
        void revokesAccessAndLogsOutTheCurrentRequest() {
            MockHttpServletRequest request = new MockHttpServletRequest();
            MockHttpSession session = new MockHttpSession();
            request.setSession(session);

            assertThat(controller.logoutEverywhere(JOHNNY, request, new MockHttpServletResponse())).isEqualTo("redirect:/login?logout");

            verify(userSessionService).logoutEverywhere("johnny", "johnny");
            assertThat(session.isInvalid()).isTrue();
        }
    }
}
