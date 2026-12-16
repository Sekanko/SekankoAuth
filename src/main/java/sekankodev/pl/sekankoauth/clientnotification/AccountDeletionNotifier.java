package sekankodev.pl.sekankoauth.clientnotification;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import sekankodev.pl.sekankoauth.authserver.client.RegisteredClientQueries;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;

import java.time.Instant;
import java.util.List;

/**
 * Queues an account deletion notification for every enabled client with a notification URI
 * ({@link SekankoClientSettings#notificationUri}); {@link ClientNotificationSender} delivers them.
 * <p>
 * Runs in the transaction of the deletion, just before its commit (outbox): the deletion and its notifications are
 * stored together or not at all, so a deletion is never left without them and a rolled back one sends nothing.
 * Every path that deletes accounts does so in a transaction.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AccountDeletionNotifier {
    private final RegisteredClientQueries clientQueries;
    private final ClientNotificationRepository notificationRepo;

    @TransactionalEventListener(phase = TransactionPhase.BEFORE_COMMIT)
    public void onAccountDeleted(AccountDeletedEvent event) {
        Instant now = Instant.now();
        List<ClientNotification> notifications = clientQueries.findAll().stream()
                .filter(client -> SekankoClientSettings.notificationUri(client) != null)
                .map(RegisteredClient::getClientId)
                .map(clientId -> new ClientNotification().setClientId(clientId).setSubject(event.userId())
                        .setCreatedAt(now).setNextAttemptAt(now))
                .toList();
        notificationRepo.saveAll(notifications);
        if (!notifications.isEmpty()) {
            log.info("Queued {} account deletion notifications for client applications", notifications.size());
        }
    }
}
