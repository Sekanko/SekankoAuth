package sekankodev.pl.sekankoauth.passwordreset;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mail.MailSendException;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.mail.MailService;
import sekankodev.pl.sekankoauth.passwordreset.PasswordResetTokenService.IssuedResetToken;
import sekankodev.pl.sekankoauth.security.ratelimit.LoginAttemptService;

import java.time.Instant;
import java.time.ZoneId;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PasswordResetServiceTest {
    private static final UUID TOKEN_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final IssuedResetToken TOKEN = new IssuedResetToken(TOKEN_ID, UUID.randomUUID(), "raw-token", "j@x.pl",
            "Johnny", Instant.parse("2026-01-01T10:00:00Z"));

    @Mock
    private PasswordResetTokenService tokenService;
    @Mock
    private MailService mailService;
    @Mock
    private LoginAttemptService loginAttemptService;

    @InjectMocks
    private PasswordResetService service;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(service, "publicUrl", "https://auth.example.com");
        ReflectionTestUtils.setField(service, "timeZone", ZoneId.of("UTC"));
    }

    @Nested
    class SendReset {

        @Test
        void mailsTheLinkAndReportsIt() {
            when(tokenService.issue("j@x.pl")).thenReturn(Optional.of(TOKEN));

            assertThat(service.sendReset(" J@X.pl ")).isTrue();

            verify(mailService).sendText(eq("j@x.pl"), anyString(),
                    contains("https://auth.example.com/reset-password?token=raw-token"));
        }

        @Test
        void reportsNothingSentWhenNoTokenWasIssued() {
            when(tokenService.issue("j@x.pl")).thenReturn(Optional.empty());

            assertThat(service.sendReset("j@x.pl")).isFalse();

            verifyNoInteractions(mailService);
        }

        @Test
        void revokesTheTokenWhenTheMailFails() {
            when(tokenService.issue("j@x.pl")).thenReturn(Optional.of(TOKEN));
            doThrow(new MailSendException("down")).when(mailService).sendText(anyString(), anyString(), anyString());

            assertThat(service.sendReset("j@x.pl")).isFalse();

            verify(tokenService).revoke(TOKEN_ID);
        }

        @Test
        void ignoresBlankAddress() {
            assertThat(service.sendReset("  ")).isFalse();

            verifyNoInteractions(tokenService, mailService);
        }
    }

    @Nested
    class RequestReset {

        @Test
        void sendsTheSameMail() {
            when(tokenService.issue("j@x.pl")).thenReturn(Optional.of(TOKEN));

            service.requestReset("j@x.pl");

            verify(mailService).sendText(anyString(), anyString(), anyString());
        }
    }
}
