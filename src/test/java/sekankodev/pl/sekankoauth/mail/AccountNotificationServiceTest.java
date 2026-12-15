package sekankodev.pl.sekankoauth.mail;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mail.MailSendException;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.common.RetentionProperties;
import sekankodev.pl.sekankoauth.user.event.AccountBlockedEvent;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.event.CredentialsChangedEvent;
import sekankodev.pl.sekankoauth.user.event.DiscordLinkedEvent;
import sekankodev.pl.sekankoauth.user.event.DiscordUnlinkedEvent;
import sekankodev.pl.sekankoauth.user.event.EmailChangedEvent;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class AccountNotificationServiceTest {
    @Mock
    private MailService mailService;

    private AccountNotificationService service;

    @Captor
    private ArgumentCaptor<String> subject;
    @Captor
    private ArgumentCaptor<String> text;

    @BeforeEach
    void setUp() {
        service = new AccountNotificationService(mailService,
                RetentionProperties.of(Duration.ofDays(7), Duration.ofDays(30), Duration.ofDays(365)));
        ReflectionTestUtils.setField(service, "contactEmail", "help@sekankodev.pl");
    }

    private void assertSent(String to) {
        verify(mailService).sendText(eq(to), subject.capture(), text.capture());
        assertThat(subject.getValue()).startsWith("SekankoAuth: ");
        assertThat(text.getValue()).startsWith("Cześć Johnny,").contains("help@sekankodev.pl");
    }

    @Nested
    class OnCredentialsChanged {

        @Test
        void notifiesAboutPasswordChange() {
            service.onCredentialsChanged(new CredentialsChangedEvent("johnny", "j@x.pl", "Johnny", false));

            assertSent("j@x.pl");
            assertThat(text.getValue()).contains("zmienione").doesNotContain("zresetowane");
        }

        @Test
        void mentionsResetLink() {
            service.onCredentialsChanged(new CredentialsChangedEvent("johnny", "j@x.pl", "Johnny", true));

            assertSent("j@x.pl");
            assertThat(text.getValue()).contains("zresetowane");
        }

        @Test
        void sendsNothingWithoutVerifiedAddress() {
            service.onCredentialsChanged(new CredentialsChangedEvent("johnny", null, "Johnny", false));

            verifyNoInteractions(mailService);
        }

        @Test
        void swallowsMailFailure() {
            doThrow(new MailSendException("smtp down")).when(mailService).sendText(anyString(), anyString(), anyString());

            assertThatNoException().isThrownBy(
                    () -> service.onCredentialsChanged(new CredentialsChangedEvent("johnny", "j@x.pl", "Johnny", false)));
        }
    }

    @Nested
    class OnEmailChanged {

        @Test
        void warnsOldAddressAndMasksNewOne() {
            service.onEmailChanged(new EmailChangedEvent("johnny", "Johnny", "old@x.pl", "new.address@example.com"));

            assertSent("old@x.pl");
            assertThat(text.getValue()).contains("n***@example.com").doesNotContain("new.address");
        }

        @Test
        void sendsNothingWhenOldAddressWasNotVerified() {
            service.onEmailChanged(new EmailChangedEvent("johnny", "Johnny", null, "new@example.com"));

            verifyNoInteractions(mailService);
        }
    }

    @Nested
    class OnDiscordLinked {

        @Test
        void notifiesAboutLink() {
            service.onDiscordLinked(new DiscordLinkedEvent("johnny", "j@x.pl", "Johnny"));

            assertSent("j@x.pl");
            assertThat(subject.getValue()).contains("Połączono");
        }
    }

    @Nested
    class OnDiscordUnlinked {

        @Test
        void notifiesAboutUnlink() {
            service.onDiscordUnlinked(new DiscordUnlinkedEvent("johnny", "j@x.pl", "Johnny"));

            assertSent("j@x.pl");
            assertThat(subject.getValue()).contains("Odłączono");
        }
    }

    @Nested
    class OnAccountDeleted {

        @Test
        void notifiesAddressCapturedBeforeDeletion() {
            service.onAccountDeleted(new AccountDeletedEvent("johnny", "j@x.pl", "Johnny"));

            assertSent("j@x.pl");
            assertThat(subject.getValue()).contains("usunięte");
        }

        @Test
        void saysSecurityLogEntriesAreKeptForTheRetentionPeriod() {
            service.onAccountDeleted(new AccountDeletedEvent("johnny", "j@x.pl", "Johnny"));

            verify(mailService).sendText(eq("j@x.pl"), anyString(), text.capture());
            assertThat(text.getValue()).contains("dziennika zdarzeń bezpieczeństwa").contains("365 dni")
                    .contains("polityką prywatności");
        }

        @Test
        void sendsNothingWithoutAddress() {
            service.onAccountDeleted(new AccountDeletedEvent("johnny", null, "Johnny"));

            verifyNoInteractions(mailService);
        }
    }

    @Nested
    class OnAccountBlocked {

        @Test
        void includesReasonButNotAdmin() {
            service.onAccountBlocked(new AccountBlockedEvent("johnny", "j@x.pl", "Johnny", "spam", "root"));

            assertSent("j@x.pl");
            assertThat(text.getValue()).contains("Przyczyna: spam").doesNotContain("root");
        }

        @Test
        void sendsNothingWithoutAddress() {
            service.onAccountBlocked(new AccountBlockedEvent("johnny", null, "Johnny", "spam", "root"));

            verifyNoInteractions(mailService);
        }
    }
}
