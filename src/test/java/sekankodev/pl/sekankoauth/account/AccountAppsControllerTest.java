package sekankodev.pl.sekankoauth.account;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import sekankodev.pl.sekankoauth.authserver.service.ClientAccessService;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AccountAppsControllerTest {
    private static final Authentication JOHNNY = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of());

    @Mock
    private ClientAccessService clientAccessService;

    @InjectMocks
    private AccountAppsController controller;

    @Nested
    class RevokeAppAccess {
        private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();

        @Test
        void revokesAndRedirectsWithSuccessMessage() {
            when(clientAccessService.revoke("johnny", "hub")).thenReturn(true);

            assertThat(controller.revokeAppAccess(JOHNNY, "hub", redirectAttributes)).isEqualTo("redirect:/account");

            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                    .containsEntry("accountMessage", "account.apps.revoked")
                    .containsEntry("accountSuccess", true);
        }

        @Test
        void reportsUnknownClient() {
            when(clientAccessService.revoke("johnny", "ghost")).thenReturn(false);

            controller.revokeAppAccess(JOHNNY, "ghost", redirectAttributes);

            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                    .containsEntry("accountMessage", "account.apps.revokeFailed")
                    .containsEntry("accountSuccess", false);
        }
    }
}
