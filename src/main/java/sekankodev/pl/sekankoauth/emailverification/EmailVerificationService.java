package sekankodev.pl.sekankoauth.emailverification;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.mail.MailException;
import org.springframework.scheduling.annotation.Async;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.util.UriComponentsBuilder;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssueResult;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssueStatus;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssuedToken;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.VerifyStatus;
import sekankodev.pl.sekankoauth.mail.MailService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.event.UserRegisteredEvent;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.UUID;
import java.util.function.Function;

@Slf4j
@Service
@RequiredArgsConstructor
public class EmailVerificationService {
    public static final String VERIFY_PATH = "/verify-email";

    private static final String SUBJECT = "Potwierdź adres e-mail - SekankoAuth";
    private static final DateTimeFormatter EXPIRY_FORMAT = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm");

    public enum ResendResult { SENT, NOT_NEEDED, TOO_SOON, FAILED }

    public enum EmailChangeResult { SENT, WRONG_PASSWORD, NOT_SUPPORTED, SAME_AS_CURRENT, EMAIL_IN_USE, TOO_SOON, FAILED }

    private final MailService mailService;
    private final EmailVerificationTokenService tokenService;
    private final SekankoUserRepository userRepo;
    private final PasswordEncoder passwordEncoder;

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
     * Asynchronous, so the registration response does not wait for the mail server, and no exception thrown here
     * can turn a successful registration into an error page (it is only logged by the async exception handler).
     */
    @Async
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

    /**
     * E-mail change from the account page: requires the current password, the new address replaces the current one
     * only after it is confirmed with the link sent to it.
     */
    public EmailChangeResult requestEmailChange(String login, String newEmail, String currentPassword) {
        SekankoUser user = userRepo.findByLogin(login).orElse(null);
        if (user == null || !user.hasLocalPassword()) {
            return EmailChangeResult.NOT_SUPPORTED;
        }
        if (currentPassword == null || !passwordEncoder.matches(currentPassword, user.getPassword())) {
            return EmailChangeResult.WRONG_PASSWORD;
        }

        IssueResult issued = tokenService.issueForEmailChange(user.getId(), newEmail);
        return switch (issued.status()) {
            case ISSUED -> deliver(issued.token(), user.getId(), this::emailChangeText)
                    ? EmailChangeResult.SENT
                    : EmailChangeResult.FAILED;
            case SAME_AS_CURRENT -> EmailChangeResult.SAME_AS_CURRENT;
            case EMAIL_IN_USE -> EmailChangeResult.EMAIL_IN_USE;
            case TOO_SOON -> EmailChangeResult.TOO_SOON;
            case NOT_NEEDED -> EmailChangeResult.NOT_SUPPORTED;
        };
    }

    /**
     * @return {@code true} if there was a pending change to cancel
     */
    public boolean cancelEmailChange(String login) {
        return userRepo.findByLogin(login)
                .map(user -> tokenService.cancelEmailChange(user.getId()))
                .orElse(false);
    }

    public VerifyStatus verify(String rawToken) {
        if (StringUtils.isBlank(rawToken)) {
            return VerifyStatus.INVALID;
        }
        VerifyStatus status;
        try {
            status = tokenService.verify(rawToken.strip());
        } catch (DataIntegrityViolationException e) {
            // another account confirmed the same address at the same moment (unique index of verified addresses)
            log.info("E-mail verification lost a race for the address: {}", e.getMostSpecificCause().getMessage());
            status = VerifyStatus.EMAIL_TAKEN;
        }
        log.info("E-mail verification attempt: {}", status);
        return status;
    }

    private ResendResult send(UUID userId) {
        IssueResult issued = tokenService.issue(userId);
        if (issued.status() != IssueStatus.ISSUED) {
            return issued.status() == IssueStatus.TOO_SOON ? ResendResult.TOO_SOON : ResendResult.NOT_NEEDED;
        }
        return deliver(issued.token(), userId, this::verificationText) ? ResendResult.SENT : ResendResult.FAILED;
    }

    /**
     * A token whose e-mail could not be sent is revoked, so it does not block an immediate retry.
     */
    private boolean deliver(IssuedToken token, UUID userId, Function<IssuedToken, String> text) {
        try {
            mailService.sendText(token.email(), SUBJECT, text.apply(token));
            log.info("Verification e-mail sent to user {}", userId);
            return true;
        } catch (MailException e) {
            tokenService.revoke(token.tokenId());
            log.warn("Could not send verification e-mail to user {}: {}", userId, e.getMessage());
            return false;
        }
    }

    private String verificationText(IssuedToken token) {
        return """
                Cześć %s,

                dziękujemy za rejestrację w SekankoAuth.
                Aby potwierdzić adres e-mail, otwórz poniższy link:

                %s

                Link jest ważny do %s i można go użyć tylko raz.

                Jeśli to nie Ty zakładałeś konto, zignoruj tę wiadomość.
                """.formatted(token.displayName(), link(token), expiresAt(token));
    }

    private String emailChangeText(IssuedToken token) {
        return """
                Cześć %s,

                ten adres został podany jako nowy adres e-mail konta w SekankoAuth.
                Aby potwierdzić zmianę, otwórz poniższy link:

                %s

                Link jest ważny do %s i można go użyć tylko raz.
                Do czasu potwierdzenia konto używa dotychczasowego adresu.

                Jeśli to nie Ty zmieniałeś adres, zignoruj tę wiadomość.
                """.formatted(token.displayName(), link(token), expiresAt(token));
    }

    private String link(IssuedToken token) {
        return UriComponentsBuilder.fromUriString(publicUrl)
                .path(VERIFY_PATH)
                .queryParam("token", token.rawToken())
                .toUriString();
    }

    private String expiresAt(IssuedToken token) {
        return EXPIRY_FORMAT.format(token.expiresAt().atZone(timeZone));
    }
}
