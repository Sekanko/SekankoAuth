package sekankodev.pl.sekankoauth.emailverification;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.util.UriComponentsBuilder;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssueResult;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssueStatus;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssuedToken;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.VerifyStatus;
import sekankodev.pl.sekankoauth.mail.MailService;
import sekankodev.pl.sekankoauth.user.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.event.UserRegisteredEvent;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class EmailVerificationService {
    public static final String VERIFY_PATH = "/verify-email";

    private static final String SUBJECT = "Potwierdź adres e-mail - SekankoAuth";
    private static final DateTimeFormatter EXPIRY_FORMAT = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm");

    public enum ResendResult { SENT, NOT_NEEDED, TOO_SOON, FAILED }

    private final MailService mailService;
    private final EmailVerificationTokenService tokenService;
    private final SekankoUserRepository userRepo;

    /**
     * Public address of this server, used to build the link in the e-mail (there is no HTTP request
     * to take it from, e.g. for accounts created at startup).
     */
    @Value("${sekanko.public-url}")
    private String publicUrl;

    @Value("${sekanko.mail.time-zone}")
    private ZoneId timeZone;

    /**
     * Runs only after the registration is committed: no e-mail for a rolled-back registration,
     * and a mail server failure does not undo the registration (the user can resend it from /account).
     */
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onUserRegistered(UserRegisteredEvent event) {
        send(event.userId());
    }

    /**
     * "Resend verification e-mail" action from the account page.
     */
    public ResendResult resend(String login) {
        return userRepo.findByLogin(login)
                .map(user -> send(user.getId()))
                .orElse(ResendResult.NOT_NEEDED);
    }

    public VerifyStatus verify(String rawToken) {
        if (StringUtils.isBlank(rawToken)) {
            return VerifyStatus.INVALID;
        }
        VerifyStatus status = tokenService.verify(rawToken.strip());
        log.info("E-mail verification attempt: {}", status);
        return status;
    }

    private ResendResult send(UUID userId) {
        IssueResult issued = tokenService.issue(userId);
        if (issued.status() != IssueStatus.ISSUED) {
            return issued.status() == IssueStatus.TOO_SOON ? ResendResult.TOO_SOON : ResendResult.NOT_NEEDED;
        }

        IssuedToken token = issued.token();
        try {
            mailService.sendText(token.email(), SUBJECT, verificationText(token));
            log.info("Verification e-mail sent to user {}", userId);
            return ResendResult.SENT;
        } catch (MailException e) {
            tokenService.revoke(token.tokenId());
            log.warn("Could not send verification e-mail to user {}: {}", userId, e.getMessage());
            return ResendResult.FAILED;
        }
    }

    private String verificationText(IssuedToken token) {
        String link = UriComponentsBuilder.fromUriString(publicUrl)
                .path(VERIFY_PATH)
                .queryParam("token", token.rawToken())
                .toUriString();
        String expiresAt = EXPIRY_FORMAT.format(token.expiresAt().atZone(timeZone));

        return """
                Cześć %s,

                dziękujemy za rejestrację w SekankoAuth.
                Aby potwierdzić adres e-mail, otwórz poniższy link:

                %s

                Link jest ważny do %s i można go użyć tylko raz.

                Jeśli to nie Ty zakładałeś konto, zignoruj tę wiadomość.
                """.formatted(token.displayName(), link, expiresAt);
    }
}
