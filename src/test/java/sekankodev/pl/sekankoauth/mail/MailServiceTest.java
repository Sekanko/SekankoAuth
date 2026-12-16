package sekankodev.pl.sekankoauth.mail;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class MailServiceTest {
    private static final String FROM = "SekankoAuth <no-reply@sekankodev.pl>";

    @Mock
    private JavaMailSender mailSender;

    @InjectMocks
    private MailService service;

    @Captor
    private ArgumentCaptor<SimpleMailMessage> message;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(service, "from", FROM);
    }

    private SimpleMailMessage sentMessage() {
        verify(mailSender).send(message.capture());
        return message.getValue();
    }

    @Nested
    class SendText {

        @Test
        void sendsPlainTextMessageFromConfiguredAddress() {
            service.sendText("john@example.com", "Subject", "Body");

            SimpleMailMessage sent = sentMessage();
            assertThat(sent.getFrom()).isEqualTo(FROM);
            assertThat(sent.getTo()).containsExactly("john@example.com");
            assertThat(sent.getSubject()).isEqualTo("Subject");
            assertThat(sent.getText()).isEqualTo("Body");
            assertThat(sent.getCc()).isNull();
            assertThat(sent.getBcc()).isNull();
        }

        @Test
        void keepsPolishCharactersAndLineBreaks() {
            String text = "Cześć Żaneta,\n\nzażółć gęślą jaźń\n";

            service.sendText("zaneta@example.com", "Potwierdź adres e-mail", text);

            SimpleMailMessage sent = sentMessage();
            assertThat(sent.getSubject()).isEqualTo("Potwierdź adres e-mail");
            assertThat(sent.getText()).isEqualTo(text);
        }

        @Test
        void sendsExactlyOneMessagePerCall() {
            service.sendText("a@example.com", "s", "t");
            service.sendText("b@example.com", "s", "t");

            verify(mailSender, times(2)).send(message.capture());
            assertThat(message.getAllValues())
                    .extracting(m -> m.getTo()[0])
                    .containsExactly("a@example.com", "b@example.com");
        }

        @Test
        void passesNullValuesToTheSender() {
            // no validation here - the caller (EmailVerificationService) always passes a stored, normalized address
            service.sendText(null, null, null);

            SimpleMailMessage sent = sentMessage();
            assertThat(sent.getTo()).containsExactly((String) null);
            assertThat(sent.getSubject()).isNull();
            assertThat(sent.getText()).isNull();
        }

        @Test
        void propagatesMailException() {
            // EmailVerificationService relies on this to revoke the token
            MailSendException smtpDown = new MailSendException("SMTP down");
            doThrow(smtpDown).when(mailSender).send(any(SimpleMailMessage.class));

            assertThatThrownBy(() -> service.sendText("john@example.com", "s", "t")).isSameAs(smtpDown);
        }
    }

    @Nested
    class TrySendText {

        @Test
        void sendsAndReportsSuccess() {
            assertThat(service.trySendText("john@example.com", "s", "t")).isTrue();

            assertThat(sentMessage().getTo()).containsExactly("john@example.com");
        }

        @Test
        void swallowsMailExceptionAndReportsFailure() {
            doThrow(new MailSendException("550 rejected: john@example.com")).when(mailSender).send(any(SimpleMailMessage.class));

            assertThat(service.trySendText("john@example.com", "s", "t")).isFalse();
        }
    }
}
