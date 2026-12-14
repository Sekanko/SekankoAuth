package sekankodev.pl.sekankoauth.web;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService.ResendResult;
import sekankodev.pl.sekankoauth.user.UserQueryService;
import sekankodev.pl.sekankoauth.user.dto.AccountSummary;

import java.util.List;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AccountViewControllerTest {
    private static final Authentication JOHNNY = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of());

    @Mock
    private UserQueryService userQueryService;
    @Mock
    private EmailVerificationService emailVerificationService;

    @InjectMocks
    private AccountViewController controller;

    @Nested
    class Account {
        private final ExtendedModelMap model = new ExtendedModelMap();

        @Test
        void showsDisplayNameAndUnverifiedEmail() {
            when(userQueryService.getAccountSummary("johnny")).thenReturn(new AccountSummary("Johnny", "john@example.com", null, false, "john@example.com", null, true, false));

            assertThat(controller.account(JOHNNY, model)).isEqualTo("account");

            assertThat(model)
                    .containsEntry("displayName", "Johnny")
                    .containsEntry("unverifiedEmail", "john@example.com");
        }

        @Test
        void hasNoEmailWhenItIsVerified() {
            when(userQueryService.getAccountSummary("johnny")).thenReturn(new AccountSummary("Johnny", null, null, false, "john@example.com", null, true, false));

            controller.account(JOHNNY, model);

            assertThat(model).containsEntry("displayName", "Johnny");
            assertThat(model.getAttribute("unverifiedEmail")).isNull();
        }

        @Test
        void throwsWithoutAuthentication() {
            // never happens behind the security filter chain (/account requires login)
            assertThatNullPointerException().isThrownBy(() -> controller.account(null, model));
        }
    }

    @Nested
    class ResendVerificationEmail {
        private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();

        @ParameterizedTest
        @CsvSource({
                "SENT,       account.verification.sent,      true",
                "NOT_NEEDED, account.verification.notNeeded, false",
                "TOO_SOON,   account.verification.tooSoon,   false",
                "FAILED,     account.verification.failed,    false"
        })
        void redirectsWithResultMessage(ResendResult result, String messageKey, boolean success) {
            when(emailVerificationService.resend("johnny")).thenReturn(result);

            assertThat(controller.resendVerificationEmail(JOHNNY, redirectAttributes)).isEqualTo("redirect:/account");

            // flash attributes - not in the URL, so a refresh does not resend the e-mail
            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                    .containsEntry("verificationMessage", messageKey)
                    .containsEntry("verificationSuccess", success);
            assertThat(redirectAttributes).isEmpty();
        }

        @ParameterizedTest
        @EnumSource(ResendResult.class)
        void everyResultHasAMessage(ResendResult result) {
            when(emailVerificationService.resend("johnny")).thenReturn(result);

            controller.resendVerificationEmail(JOHNNY, redirectAttributes);

            assertThat(MessageKeys.all()).contains((String) redirectAttributes.getFlashAttributes().get("verificationMessage"));
        }

        @Test
        void propagatesUnexpectedFailure() {
            IllegalStateException unexpected = new IllegalStateException("db down");
            when(emailVerificationService.resend("johnny")).thenThrow(unexpected);

            assertThatThrownBy(() -> controller.resendVerificationEmail(JOHNNY, redirectAttributes)).isSameAs(unexpected);
            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes())).isEmpty();
        }
    }
}
