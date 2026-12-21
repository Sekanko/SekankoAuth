package sekankodev.pl.sekankoauth.account;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import sekankodev.pl.sekankoauth.MessageKeys;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AccountPasskeysControllerTest {
    private static final Authentication JOHNNY = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of());

    @Mock
    private PasskeyService passkeyService;

    @InjectMocks
    private AccountPasskeysController controller;

    private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();

    @Test
    void deletesOwnPasskeyAndRedirectsWithSuccessMessage() {
        when(passkeyService.delete("johnny", "cred-1")).thenReturn(true);

        assertThat(controller.deletePasskey(JOHNNY, "cred-1", redirectAttributes)).isEqualTo("redirect:/account");

        assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                .containsEntry("accountMessage", "account.passkeys.removed")
                .containsEntry("accountSuccess", true);
    }

    @Test
    void reportsPasskeyThatIsNotOwn() {
        when(passkeyService.delete("johnny", "foreign")).thenReturn(false);

        controller.deletePasskey(JOHNNY, "foreign", redirectAttributes);

        assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                .containsEntry("accountMessage", "account.passkeys.removeFailed")
                .containsEntry("accountSuccess", false);
    }

    @Test
    void messagesExist() {
        assertThat(MessageKeys.all()).contains("account.passkeys.removed", "account.passkeys.removeFailed");
    }
}
