package sekankodev.pl.sekankoauth.account;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.validation.BindingResult;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import sekankodev.pl.sekankoauth.MessageKeys;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService.ResendResult;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService.EmailChangeResult;
import sekankodev.pl.sekankoauth.emailverification.dto.ChangeEmailForm;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;
import sekankodev.pl.sekankoauth.security.ratelimit.PasswordCheckLimiter;
import sekankodev.pl.sekankoauth.user.dto.ChangePasswordForm;
import sekankodev.pl.sekankoauth.user.service.PasswordChangeService;
import sekankodev.pl.sekankoauth.user.service.PasswordChangeService.PasswordChangeResult;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService.UserSession;
import sekankodev.pl.sekankoauth.user.service.AccountDeletionService;
import sekankodev.pl.sekankoauth.user.service.AccountDeletionService.DeletionResult;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;
import sekankodev.pl.sekankoauth.user.dto.AccountSummary;

import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AccountViewControllerTest {
    private static final Authentication JOHNNY = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of());

    @Mock
    private UserQueryService userQueryService;
    @Mock
    private EmailVerificationService emailVerificationService;

    @Mock
    private AccountDeletionService accountDeletionService;

    @Mock
    private ConnectedApps connectedApps;
    @Mock
    private UserSessionService userSessionService;
    @Mock
    private PasskeyService passkeyService;
    @Mock
    private PasswordCheckLimiter passwordCheckLimiter;
    @Mock
    private PasswordChangeService passwordChangeService;

    @InjectMocks
    private AccountViewController controller;

    @Nested
    class Account {
        private final ExtendedModelMap model = new ExtendedModelMap();

        @Test
        void showsDisplayNameAndUnverifiedEmail() {
            when(userQueryService.getAccountSummary("johnny")).thenReturn(new AccountSummary("Johnny", "john@example.com", null, false, "john@example.com", null, true, false));

            assertThat(controller.account(JOHNNY, model, Locale.ROOT)).isEqualTo("account/account");

            assertThat(model)
                    .containsEntry("displayName", "Johnny")
                    .containsEntry("unverifiedEmail", "john@example.com");
        }

        @Test
        void hasNoEmailWhenItIsVerified() {
            when(userQueryService.getAccountSummary("johnny")).thenReturn(new AccountSummary("Johnny", null, null, false, "john@example.com", null, true, false));

            controller.account(JOHNNY, model, Locale.ROOT);

            assertThat(model).containsEntry("displayName", "Johnny");
            assertThat(model.getAttribute("unverifiedEmail")).isNull();
        }

        @Test
        void listsConnectedAppsAndSessions() {
            ReflectionTestUtils.setField(controller, "timeZone", ZoneId.of("UTC"));
            when(userQueryService.getAccountSummary("johnny")).thenReturn(AccountSummary.unknown("johnny"));
            List<ConnectedApps.ConnectedApp> apps = List.of(new ConnectedApps.ConnectedApp("hub", "Hub", List.of(), null));
            List<UserSession> sessions = List.of(new UserSession("Firefox / macOS", "10.0.0.1", Instant.parse("2026-01-01T10:00:00Z"), true));
            when(connectedApps.forLogin("johnny", Locale.ROOT)).thenReturn(apps);
            when(userSessionService.list("johnny")).thenReturn(sessions);

            controller.account(JOHNNY, model, Locale.ROOT);

            assertThat(model)
                    .containsEntry("connectedApps", apps)
                    .containsEntry("sessions", sessions)
                    .containsEntry("timeZone", ZoneId.of("UTC"));
        }

        @Test
        void listsPasskeysOfAdministrator() {
            ReflectionTestUtils.setField(controller, "adminRole", "ROLE_ADMIN");
            Authentication admin = UsernamePasswordAuthenticationToken.authenticated("johnny", null,
                    List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));
            List<PasskeyService.Passkey> passkeys = List.of(
                    new PasskeyService.Passkey("cred-1", "Telefon", Instant.parse("2026-01-01T10:00:00Z"), null));
            when(userQueryService.getAccountSummary("johnny")).thenReturn(AccountSummary.unknown("johnny"));
            when(passkeyService.list("johnny")).thenReturn(passkeys);

            controller.account(admin, model, Locale.ROOT);

            assertThat(model)
                    .containsEntry("isAdmin", true)
                    .containsEntry("passkeys", passkeys)
                    .containsEntry("passkeyConfirmed", false);
        }

        @Test
        void knowsThePasskeyWasConfirmedInThisSession() {
            ReflectionTestUtils.setField(controller, "adminRole", "ROLE_ADMIN");
            Authentication admin = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of(
                    new SimpleGrantedAuthority("ROLE_ADMIN"),
                    FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY)));
            when(userQueryService.getAccountSummary("johnny")).thenReturn(AccountSummary.unknown("johnny"));

            controller.account(admin, model, Locale.ROOT);

            assertThat(model).containsEntry("passkeyConfirmed", true);
        }

        @Test
        void hasNoPasskeysForOtherUsers() {
            ReflectionTestUtils.setField(controller, "adminRole", "ROLE_ADMIN");
            Authentication user = UsernamePasswordAuthenticationToken.authenticated("johnny", null,
                    List.of(new SimpleGrantedAuthority("ROLE_USER")));
            when(userQueryService.getAccountSummary("johnny")).thenReturn(AccountSummary.unknown("johnny"));

            controller.account(user, model, Locale.ROOT);

            assertThat(model).containsEntry("isAdmin", false).doesNotContainKey("passkeys");
            verifyNoInteractions(passkeyService);
        }

        @Test
        void throwsWithoutAuthentication() {
            // never happens behind the security filter chain (/account requires login)
            assertThatNullPointerException().isThrownBy(() -> controller.account(null, model, Locale.ROOT));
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

    @Nested
    class DeleteAccount {
        private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();

        private String delete(boolean fromTerms) {
            return controller.deleteAccount(JOHNNY, "bad", null, fromTerms,
                    new MockHttpServletRequest(), new MockHttpServletResponse(), redirectAttributes);
        }

        @Test
        void returnsToAccountPageAfterFailure() {
            when(accountDeletionService.deleteAccount("johnny", "bad", null)).thenReturn(DeletionResult.WRONG_PASSWORD);

            assertThat(delete(false)).isEqualTo("redirect:/account");

            assertThat(redirectAttributes.getFlashAttributes().get("accountMessage")).isEqualTo("account.error.wrongPassword");
        }

        @Test
        void returnsToTermsPageAfterFailureFromThere() {
            when(accountDeletionService.deleteAccount("johnny", "bad", null)).thenReturn(DeletionResult.WRONG_PASSWORD);

            assertThat(delete(true)).isEqualTo("redirect:/terms/accept");
        }

        @Test
        void logsOutAndGoesToLoginAfterDeletion() {
            when(accountDeletionService.deleteAccount("johnny", "bad", null)).thenReturn(DeletionResult.DELETED);

            assertThat(delete(true)).isEqualTo("redirect:/login?deleted");
            verify(passwordCheckLimiter).reset("johnny");
        }

        @Test
        void countsAWrongPassword() {
            when(accountDeletionService.deleteAccount("johnny", "bad", null)).thenReturn(DeletionResult.WRONG_PASSWORD);

            delete(false);

            verify(passwordCheckLimiter).recordFailure("johnny");
        }

        @Test
        void refusesWithoutCheckingThePasswordWhenBlocked() {
            when(passwordCheckLimiter.isBlocked("johnny")).thenReturn(true);

            assertThat(delete(false)).isEqualTo("redirect:/account");

            assertThat(redirectAttributes.getFlashAttributes().get("accountMessage"))
                    .isEqualTo("account.error.tooManyPasswordAttempts");
            verifyNoInteractions(accountDeletionService);
        }
    }

    @Nested
    class ChangePassword {
        private final ExtendedModelMap model = new ExtendedModelMap();
        private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();
        private final ChangePasswordForm form = new ChangePasswordForm("old", "new-secret1");
        private final BindingResult bindingResult = new BeanPropertyBindingResult(form, "passwordForm");

        private String change() {
            return controller.changePassword(JOHNNY, form, bindingResult, model, Locale.ROOT, redirectAttributes);
        }

        @Test
        void countsAWrongPassword() {
            when(userQueryService.getAccountSummary("johnny")).thenReturn(AccountSummary.unknown("johnny"));
            when(passwordChangeService.changePassword("johnny", "old", "new-secret1")).thenReturn(PasswordChangeResult.WRONG_PASSWORD);

            assertThat(change()).isEqualTo("account/account");

            verify(passwordCheckLimiter).recordFailure("johnny");
            assertThat(bindingResult.getFieldError("currentPassword").getCode()).isEqualTo("account.error.wrongPassword");
        }

        @Test
        void clearsTheCounterAfterASuccessfulChange() {
            when(passwordChangeService.changePassword("johnny", "old", "new-secret1")).thenReturn(PasswordChangeResult.CHANGED);

            assertThat(change()).isEqualTo("redirect:/account");

            verify(passwordCheckLimiter).reset("johnny");
        }

        @Test
        void refusesWithoutCheckingThePasswordWhenBlocked() {
            when(userQueryService.getAccountSummary("johnny")).thenReturn(AccountSummary.unknown("johnny"));
            when(passwordCheckLimiter.isBlocked("johnny")).thenReturn(true);

            assertThat(change()).isEqualTo("account/account");

            assertThat(bindingResult.getGlobalError().getCode()).isEqualTo("account.error.tooManyPasswordAttempts");
            verifyNoInteractions(passwordChangeService);
        }

        @Test
        void limitMessageExists() {
            assertThat(MessageKeys.all()).contains("account.error.tooManyPasswordAttempts");
        }
    }

    @Nested
    class ChangeEmail {
        private final ExtendedModelMap model = new ExtendedModelMap();
        private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();
        private final ChangeEmailForm form = new ChangeEmailForm("new@example.com", "old");
        private final BindingResult bindingResult = new BeanPropertyBindingResult(form, "emailForm");

        private String change() {
            return controller.changeEmail(JOHNNY, form, bindingResult, model, Locale.ROOT, redirectAttributes);
        }

        @Test
        void countsAWrongPassword() {
            when(userQueryService.getAccountSummary("johnny")).thenReturn(AccountSummary.unknown("johnny"));
            when(emailVerificationService.requestEmailChange("johnny", "new@example.com", "old"))
                    .thenReturn(EmailChangeResult.WRONG_PASSWORD);

            change();

            verify(passwordCheckLimiter).recordFailure("johnny");
        }

        @Test
        void clearsTheCounterAfterASuccessfulRequest() {
            when(emailVerificationService.requestEmailChange("johnny", "new@example.com", "old"))
                    .thenReturn(EmailChangeResult.SENT);

            assertThat(change()).isEqualTo("redirect:/account");

            verify(passwordCheckLimiter).reset("johnny");
        }

        @Test
        void refusesWithoutCheckingThePasswordWhenBlocked() {
            when(userQueryService.getAccountSummary("johnny")).thenReturn(AccountSummary.unknown("johnny"));
            when(passwordCheckLimiter.isBlocked("johnny")).thenReturn(true);

            assertThat(change()).isEqualTo("account/account");

            assertThat(bindingResult.getGlobalError().getCode()).isEqualTo("account.error.tooManyPasswordAttempts");
            verifyNoInteractions(emailVerificationService);
        }
    }
}
