package sekankodev.pl.sekankoauth.passwordreset;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;
import sekankodev.pl.sekankoauth.common.util.EmailNormalizer;
import sekankodev.pl.sekankoauth.mail.MailService;
import sekankodev.pl.sekankoauth.passwordreset.PasswordResetTokenService.IssuedResetToken;
import sekankodev.pl.sekankoauth.passwordreset.PasswordResetTokenService.ResetResult;
import sekankodev.pl.sekankoauth.passwordreset.PasswordResetTokenService.ResetStatus;
import sekankodev.pl.sekankoauth.security.ratelimit.LoginAttemptService;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * "Forgot password": a reset link is sent only to a verified address of an account with its own password.
 * The page always shows the same answer, so it cannot be used to check which addresses have accounts.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PasswordResetService {
    public static final String RESET_PATH = "/reset-password";

    private static final String SUBJECT = "Reset hasła - SekankoAuth";
    private static final DateTimeFormatter EXPIRY_FORMAT = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm");

    private final PasswordResetTokenService tokenService;
    private final MailService mailService;
    private final LoginAttemptService loginAttemptService;

    @Value("${sekanko.public-url}")
    private String publicUrl;

    @Value("${sekanko.mail.time-zone}")
    private ZoneId timeZone;

    /**
     * Asynchronous: the response time must not depend on whether an e-mail was sent (it would reveal
     * that the address has an account), and the page does not wait for the mail server.
     */
    @Async
    public void requestReset(String email) {
        sendReset(email);
    }

    /**
     * Synchronous version for callers that report the outcome (an administrator forcing a reset), who already know
     * the account exists.
     *
     * @return whether a reset e-mail was sent
     */
    public boolean sendReset(String email) {
        String normalized = EmailNormalizer.normalize(email);
        if (normalized == null) {
            return false;
        }
        IssuedResetToken token = tokenService.issue(normalized).orElse(null);
        if (token == null) {
            log.info("Password reset requested for an address without a matching account (or too soon)");
            return false;
        }
        try {
            mailService.sendText(token.email(), SUBJECT, resetText(token));
            log.info("Password reset e-mail sent to user {}", token.userId());
            return true;
        } catch (MailException e) {
            tokenService.revoke(token.tokenId());
            log.warn("Could not send password reset e-mail to user {}: {}", token.userId(), e.getMessage());
            return false;
        }
    }

    public ResetStatus check(String rawToken) {
        return StringUtils.isBlank(rawToken) ? ResetStatus.INVALID : tokenService.check(rawToken.strip());
    }

    /**
     * Also lifts a temporary login lock: after proving ownership of the address the user should be able to log in.
     */
    public ResetStatus resetPassword(String rawToken, String newPassword) {
        if (StringUtils.isBlank(rawToken)) {
            return ResetStatus.INVALID;
        }
        ResetResult result = tokenService.resetPassword(rawToken.strip(), newPassword);
        if (result.status() == ResetStatus.RESET) {
            loginAttemptService.reset(result.login());
        }
        log.info("Password reset attempt: {}", result.status());
        return result.status();
    }

    private String resetText(IssuedResetToken token) {
        String link = UriComponentsBuilder.fromUriString(publicUrl)
                .path(RESET_PATH)
                .queryParam("token", token.rawToken())
                .toUriString();
        String expiresAt = EXPIRY_FORMAT.format(token.expiresAt().atZone(timeZone));

        return """
                Cześć %s,

                otrzymaliśmy prośbę o zresetowanie hasła do konta w SekankoAuth.
                Aby ustawić nowe hasło, otwórz poniższy link:

                %s

                Link jest ważny do %s i można go użyć tylko raz.

                Jeśli to nie Ty prosiłeś o reset, zignoruj tę wiadomość - hasło pozostanie bez zmian.
                """.formatted(token.displayName(), link, expiresAt);
    }
}
