package sekankodev.pl.sekankoauth.web;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.VerifyStatus;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class EmailVerificationViewControllerTest {
    private static final String RESULT_REDIRECT = "redirect:/verify-email/result";

    @Mock
    private EmailVerificationService emailVerificationService;

    @InjectMocks
    private EmailVerificationViewController controller;

    @Nested
    class ConfirmPage {
        private final ExtendedModelMap model = new ExtendedModelMap();

        @Test
        void showsConfirmationWithoutConsumingToken() {
            // mail scanners open links with GET - they must not use up the token
            assertThat(controller.confirmPage("AbC-123_xyz", model)).isEqualTo("verify-email");

            assertThat(model).containsEntry("token", "AbC-123_xyz");
            verifyNoInteractions(emailVerificationService);
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"   ", "<script>alert(1)</script>"})
        void passesAnyTokenToTheView(String token) {
            // the view escapes it; validation happens only on POST
            assertThat(controller.confirmPage(token, model)).isEqualTo("verify-email");

            assertThat(model.getAttribute("token")).isEqualTo(token);
            verifyNoInteractions(emailVerificationService);
        }
    }

    @Nested
    class Verify {
        private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();

        @ParameterizedTest
        @CsvSource({
                "VERIFIED, verify.result.verified, true",
                "EXPIRED,  verify.result.expired,  false",
                "INVALID,  verify.result.invalid,  false"
        })
        void redirectsToResultWithStatus(VerifyStatus status, String messageKey, boolean success) {
            when(emailVerificationService.verify("AbC-123_xyz")).thenReturn(status);

            assertThat(controller.verify("AbC-123_xyz", redirectAttributes)).isEqualTo(RESULT_REDIRECT);

            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                    .containsEntry("verificationStatus", messageKey)
                    .containsEntry("verificationSuccess", success);
            // the token must not end up in the redirect URL
            assertThat(redirectAttributes).isEmpty();
        }

        @Test
        void passesMissingTokenToServiceWhichRejectsIt() {
            when(emailVerificationService.verify(null)).thenReturn(VerifyStatus.INVALID);

            assertThat(controller.verify(null, redirectAttributes)).isEqualTo(RESULT_REDIRECT);

            verify(emailVerificationService).verify(null);
            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes())).containsEntry("verificationStatus", "verify.result.invalid");
        }

        @ParameterizedTest
        @EnumSource(VerifyStatus.class)
        void everyStatusHasAMessage(VerifyStatus status) {
            when(emailVerificationService.verify("t")).thenReturn(status);

            controller.verify("t", redirectAttributes);

            assertThat(MessageKeys.all()).contains((String) redirectAttributes.getFlashAttributes().get("verificationStatus"));
        }
    }

    @Nested
    class Result {
        private final ExtendedModelMap model = new ExtendedModelMap();

        @Test
        void showsResultAfterVerification() {
            model.addAttribute("verificationStatus", "verify.result.verified");

            assertThat(controller.result(model)).isEqualTo("verify-email");
        }

        @Test
        void redirectsHomeWhenOpenedDirectly() {
            assertThat(controller.result(model)).isEqualTo("redirect:/");
        }

        @Test
        void redirectsHomeWhenOnlyOtherAttributesArePresent() {
            model.addAttribute("verificationSuccess", true);

            assertThat(controller.result(model)).isEqualTo("redirect:/");
        }
    }
}
