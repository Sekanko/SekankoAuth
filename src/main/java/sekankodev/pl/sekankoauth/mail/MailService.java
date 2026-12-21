package sekankodev.pl.sekankoauth.mail;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;
import sekankodev.pl.sekankoauth.common.util.EmailMasker;

/**
 * Thin wrapper around {@link JavaMailSender}, so the sender address is configured in one place.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MailService {
    private final JavaMailSender mailSender;

    @Value("${sekanko.mail.from}")
    private String from;

    public void sendText(String to, String subject, String text) throws MailException {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(to);
        message.setSubject(subject);
        message.setText(text);
        mailSender.send(message);
    }

    /**
     * For e-mails whose failure must not stop the caller (notifications, service messages): a failure is logged with
     * the masked address and only the exception class, because the message of a mail exception can contain the full
     * addresses.
     *
     * @return {@code false} when the e-mail could not be sent
     */
    public boolean trySendText(String to, String subject, String text) {
        try {
            sendText(to, subject, text);
            return true;
        } catch (RuntimeException e) {
            log.warn("Could not send the e-mail '{}' to {}: {}", subject, EmailMasker.mask(to), e.getClass().getSimpleName());
            return false;
        }
    }
}
