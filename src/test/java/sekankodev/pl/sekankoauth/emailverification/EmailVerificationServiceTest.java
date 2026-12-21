package sekankodev.pl.sekankoauth.emailverification;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mail.MailAuthenticationException;
import org.springframework.mail.MailException;
import org.springframework.mail.MailParseException;
import org.springframework.mail.MailSendException;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationService.ResendResult;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssueResult;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssueStatus;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssuedToken;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.VerifyStatus;
import sekankodev.pl.sekankoauth.mail.MailService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.event.UserRegisteredEvent;

import java.time.Instant;
import java.time.ZoneId;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class EmailVerificationServiceTest {
    private static final UUID USER_ID = UUID.fromString("55555555-5555-5555-5555-555555555555");
    private static final UUID TOKEN_ID = UUID.fromString("66666666-6666-6666-6666-666666666666");
    private static final String SUBJECT = "Potwierdź adres e-mail - SekankoAuth";
    private static final String RAW_TOKEN = "AbC-123_xyz";
    /** 10:30 UTC = 11:30 in Warsaw (CET, winter time). */
    private static final Instant EXPIRES_AT = Instant.parse("2026-01-15T10:30:00Z");

    @Mock
    private MailService mailService;
    @Mock
    private EmailVerificationTokenService tokenService;
    @Mock
    private SekankoUserRepository userRepo;

    @InjectMocks
    private EmailVerificationService service;

    @Captor
    private ArgumentCaptor<String> mailText;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(service, "publicUrl", "https://auth.sekanko.pl");
        ReflectionTestUtils.setField(service, "timeZone", ZoneId.of("Europe/Warsaw"));
    }

    private static IssueResult issued(Instant expiresAt) {
        return new IssueResult(IssueStatus.ISSUED,
                new IssuedToken(TOKEN_ID, RAW_TOKEN, "john@example.com", "Johnny", expiresAt));
    }

    private static IssueResult issued() {
        return issued(EXPIRES_AT);
    }

    private String sentText() {
        verify(mailService).sendText(eq("john@example.com"), eq(SUBJECT), mailText.capture());
        return mailText.getValue();
    }

    @Nested
    class OnUserRegistered {

        @Test
        void sendsVerificationEmail() {
            when(tokenService.issue(USER_ID)).thenReturn(issued());

            service.onUserRegistered(new UserRegisteredEvent(USER_ID));

            assertThat(sentText())
                    .startsWith("Cześć Johnny,")
                    .contains("https://auth.sekanko.pl/verify-email?token=" + RAW_TOKEN)
                    .contains("Link jest ważny do 15.01.2026 11:30");
            verify(tokenService, never()).revoke(any());
        }

        @ParameterizedTest
        @EnumSource(value = IssueStatus.class, names = {"NOT_NEEDED", "TOO_SOON"})
        void sendsNothingWhenNoTokenIssued(IssueStatus status) {
            when(tokenService.issue(USER_ID)).thenReturn(new IssueResult(status, null));

            service.onUserRegistered(new UserRegisteredEvent(USER_ID));

            verifyNoInteractions(mailService);
        }

        @Test
        void mailFailureDoesNotPropagateAndRevokesToken() {
            // the registration is already committed - the listener must not blow up, the user can resend later
            when(tokenService.issue(USER_ID)).thenReturn(issued());
            doThrow(new MailSendException("SMTP down")).when(mailService).sendText(anyString(), anyString(), anyString());

            assertThatNoException().isThrownBy(() -> service.onUserRegistered(new UserRegisteredEvent(USER_ID)));

            verify(tokenService).revoke(TOKEN_ID);
        }

        @Test
        void throwsOnNullEvent() {
            assertThatNullPointerException().isThrownBy(() -> service.onUserRegistered(null));

            verifyNoInteractions(tokenService, mailService);
        }
    }

    @Nested
    class Resend {
        private final SekankoUser user = new SekankoUser().setId(USER_ID).setLogin("johnny");

        @Test
        void sendsEmailForKnownUser() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            when(tokenService.issue(USER_ID)).thenReturn(issued());

            assertThat(service.resend("johnny")).isEqualTo(ResendResult.SENT);

            assertThat(sentText()).contains("token=" + RAW_TOKEN);
        }

        @Test
        void notNeededForUnknownLogin() {
            when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

            assertThat(service.resend("ghost")).isEqualTo(ResendResult.NOT_NEEDED);

            verifyNoInteractions(tokenService, mailService);
        }

        @Test
        void notNeededForNullLogin() {
            when(userRepo.findByLogin(null)).thenReturn(Optional.empty());

            assertThat(service.resend(null)).isEqualTo(ResendResult.NOT_NEEDED);

            verifyNoInteractions(tokenService, mailService);
        }

        @Test
        void notNeededWhenEmailIsAlreadyVerified() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            when(tokenService.issue(USER_ID)).thenReturn(new IssueResult(IssueStatus.NOT_NEEDED, null));

            assertThat(service.resend("johnny")).isEqualTo(ResendResult.NOT_NEEDED);

            verifyNoInteractions(mailService);
        }

        @Test
        void tooSoonWithinCooldown() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            when(tokenService.issue(USER_ID)).thenReturn(new IssueResult(IssueStatus.TOO_SOON, null));

            assertThat(service.resend("johnny")).isEqualTo(ResendResult.TOO_SOON);

            verifyNoInteractions(mailService);
        }

        static Stream<Arguments> mailExceptions() {
            return Stream.of(
                    arguments(new MailSendException("SMTP down")),
                    arguments(new MailAuthenticationException("bad credentials")),
                    arguments(new MailParseException("bad address"))
            );
        }

        @ParameterizedTest
        @MethodSource("mailExceptions")
        void failedWhenMailCannotBeSentAndTokenIsRevoked(MailException failure) {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            when(tokenService.issue(USER_ID)).thenReturn(issued());
            doThrow(failure).when(mailService).sendText(anyString(), anyString(), anyString());

            assertThat(service.resend("johnny")).isEqualTo(ResendResult.FAILED);

            verify(tokenService).revoke(TOKEN_ID);
        }

        @Test
        void nonMailExceptionPropagatesAndTokenIsNotRevoked() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            when(tokenService.issue(USER_ID)).thenReturn(issued());
            IllegalStateException unexpected = new IllegalStateException("unexpected");
            doThrow(unexpected).when(mailService).sendText(anyString(), anyString(), anyString());

            assertThatThrownBy(() -> service.resend("johnny")).isSameAs(unexpected);

            verify(tokenService, never()).revoke(any());
        }
    }

    @Nested
    class Verify {

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {" ", "   ", "\t", "\n"})
        void blankTokenIsInvalidWithoutDatabaseLookup(String token) {
            assertThat(service.verify(token)).isEqualTo(VerifyStatus.INVALID);

            verifyNoInteractions(tokenService);
        }

        @Test
        void stripsWhitespaceAroundToken() {
            when(tokenService.verify(RAW_TOKEN)).thenReturn(VerifyStatus.VERIFIED);

            assertThat(service.verify("  " + RAW_TOKEN + "\n")).isEqualTo(VerifyStatus.VERIFIED);
        }

        @ParameterizedTest
        @EnumSource(VerifyStatus.class)
        void returnsStatusFromTokenService(VerifyStatus status) {
            when(tokenService.verify(RAW_TOKEN)).thenReturn(status);

            assertThat(service.verify(RAW_TOKEN)).isEqualTo(status);
        }
    }

    /**
     * The private {@code verificationText(IssuedToken)}, exercised through {@code onUserRegistered}.
     */
    @Nested
    class VerificationText {

        private String send() {
            when(tokenService.issue(USER_ID)).thenReturn(issued());
            service.onUserRegistered(new UserRegisteredEvent(USER_ID));
            return sentText();
        }

        @Test
        void usesFixedSubjectAndRecipient() {
            when(tokenService.issue(USER_ID)).thenReturn(issued());

            service.onUserRegistered(new UserRegisteredEvent(USER_ID));

            verify(mailService).sendText(eq("john@example.com"), eq(SUBJECT), anyString());
        }

        @Test
        void expiryIsShownInSummerTime() {
            when(tokenService.issue(USER_ID)).thenReturn(issued(Instant.parse("2026-07-01T10:30:00Z")));

            service.onUserRegistered(new UserRegisteredEvent(USER_ID));

            assertThat(sentText()).contains("Link jest ważny do 01.07.2026 12:30");
        }

        @Test
        void expiryIsShownInConfiguredTimeZone() {
            ReflectionTestUtils.setField(service, "timeZone", ZoneId.of("UTC"));

            assertThat(send()).contains("Link jest ważny do 15.01.2026 10:30");
        }

        @ParameterizedTest
        @CsvSource({
                "https://auth.sekanko.pl,       https://auth.sekanko.pl/verify-email?token=",
                "https://auth.sekanko.pl/,      https://auth.sekanko.pl/verify-email?token=",
                "https://sekanko.pl/auth,       https://sekanko.pl/auth/verify-email?token=",
                "http://localhost:8080,         http://localhost:8080/verify-email?token="
        })
        void buildsLinkFromPublicUrl(String publicUrl, String expectedLinkPrefix) {
            ReflectionTestUtils.setField(service, "publicUrl", publicUrl);

            assertThat(send()).contains(expectedLinkPrefix + RAW_TOKEN);
        }

        @Test
        void linkUsesVerifyPathConstant() {
            assertThat(EmailVerificationService.VERIFY_PATH).isEqualTo("/verify-email");
            assertThat(send()).contains(EmailVerificationService.VERIFY_PATH + "?token=");
        }
    }
}
