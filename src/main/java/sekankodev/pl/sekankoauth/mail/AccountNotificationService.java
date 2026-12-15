package sekankodev.pl.sekankoauth.mail;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import sekankodev.pl.sekankoauth.common.RetentionProperties;
import sekankodev.pl.sekankoauth.common.util.DurationFormatter;
import sekankodev.pl.sekankoauth.common.util.EmailMasker;
import sekankodev.pl.sekankoauth.user.event.AccountBlockedEvent;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.event.CredentialsChangedEvent;
import sekankodev.pl.sekankoauth.user.event.DiscordLinkedEvent;
import sekankodev.pl.sekankoauth.user.event.DiscordUnlinkedEvent;
import sekankodev.pl.sekankoauth.user.event.EmailChangedEvent;

/**
 * Tells the account owner about security-relevant changes, so an account takeover does not go unnoticed.
 * Sent in the background after the commit (nothing is sent for a rolled back change) and only to a verified
 * address: an unverified one may belong to someone else. A failed e-mail is logged and never fails the action.
 * The e-mail change goes to the old address, because the new one is in the hands of whoever requested the change.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AccountNotificationService {
    private final MailService mailService;
    private final RetentionProperties retention;

    @Value("${sekanko.legal.contact-email}")
    private String contactEmail;

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onCredentialsChanged(CredentialsChangedEvent event) {
        String how = event.viaReset() ? "zresetowane za pomocą linku z e-maila" : "zmienione";
        send(event.email(), event.displayName(), "Hasło do konta zostało zmienione",
                "Hasło do Twojego konta w SekankoAuth zostało " + how + ". Pozostałe sesje i dostęp aplikacji "
                        + "zostały wylogowane.");
    }

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onEmailChanged(EmailChangedEvent event) {
        send(event.oldEmail(), event.displayName(), "Adres e-mail konta został zmieniony",
                "Adres e-mail Twojego konta w SekankoAuth został zmieniony na " + EmailMasker.mask(event.newEmail())
                        + ". Od teraz wiadomości będą przychodzić na nowy adres.");
    }

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onDiscordLinked(DiscordLinkedEvent event) {
        send(event.email(), event.displayName(), "Połączono konto Discord",
                "Do Twojego konta w SekankoAuth zostało połączone konto Discord. Możesz się teraz nim logować.");
    }

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onDiscordUnlinked(DiscordUnlinkedEvent event) {
        send(event.email(), event.displayName(), "Odłączono konto Discord",
                "Konto Discord zostało odłączone od Twojego konta w SekankoAuth. Logowanie przez Discord "
                        + "nie jest już możliwe.");
    }

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAccountDeleted(AccountDeletedEvent event) {
        send(event.email(), event.displayName(), "Konto zostało usunięte",
                "Twoje konto w SekankoAuth i jego dane zostały usunięte. Sesje i dostęp aplikacji wygasły. Wyjątek: wpisy "
                        + "dziennika zdarzeń bezpieczeństwa (np. logowania z adresem IP) zachowujemy jeszcze przez "
                        + DurationFormatter.format(retention.auditRetention())
                        + " od zdarzenia, zgodnie z polityką prywatności.");
    }

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAccountBlocked(AccountBlockedEvent event) {
        send(event.email(), event.displayName(), "Konto zostało zablokowane",
                "Twoje konto w SekankoAuth zostało zablokowane przez administratora.\n\nPrzyczyna: " + event.reason());
    }

    private void send(String to, String displayName, String subject, String message) {
        if (to == null) {
            return;
        }
        String text = "Cześć " + displayName + ",\n\n" + message
                + "\n\nJeśli to nie Ty albo masz pytania, napisz na adres " + contactEmail + ".\n\nZespół SekankoAuth";
        try {
            mailService.sendText(to, "SekankoAuth: " + subject, text);
        } catch (RuntimeException e) {
            log.warn("Could not send the notification '{}' to {}", subject, EmailMasker.mask(to), e);
        }
    }
}
