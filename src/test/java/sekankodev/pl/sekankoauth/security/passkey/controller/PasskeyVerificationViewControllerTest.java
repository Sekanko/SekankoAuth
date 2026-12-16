package sekankodev.pl.sekankoauth.security.passkey.controller;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.ui.ExtendedModelMap;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PasskeyVerificationViewControllerTest {
    private static final Authentication JOHNNY = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of());

    @Mock
    private PasskeyService passkeyService;

    @InjectMocks
    private PasskeyVerificationViewController controller;

    private final ExtendedModelMap model = new ExtendedModelMap();

    @Test
    void offersPasskeyConfirmation() {
        when(passkeyService.hasPasskeys("johnny")).thenReturn(true);

        assertThat(controller.passkeyPage(JOHNNY, model)).isEqualTo("auth/login-passkey");

        assertThat(model).containsEntry("hasPasskeys", true);
    }

    @Test
    void pointsToAccountPageWithoutPasskey() {
        when(passkeyService.hasPasskeys("johnny")).thenReturn(false);

        controller.passkeyPage(JOHNNY, model);

        assertThat(model).containsEntry("hasPasskeys", false);
    }
}
