package sekankodev.pl.sekankoauth.clientnotification;

import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.client.ResourceAccessException;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.common.RetentionProperties;

import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/**
 * Delivers queued account deletion notifications ({@link ClientNotification}) every
 * {@code sekanko.client-notification.interval}, at most {@link #BATCH_SIZE} per run.
 * <p>
 * A failed delivery is retried after 1 minute, then after twice as long each time, at most {@link #MAX_RETRY_DELAY}
 * apart and never later than {@code sekanko.client-notification.max-age} after queuing. Rows older than that are
 * deleted at the start of every run (and a failure at the limit deletes its row at once), so the account id is not kept
 * longer (the privacy policy names this period). A notification for a client that is gone, disabled or has no
 * notification URI any more is dropped.
 * <p>
 * When a client cannot be reached (connection error or timeout), its other rows wait for the next run instead of
 * each waiting for the timeout again.
 * <p>
 * Every notification is delivered in its own transaction, holding a row lock ({@code SKIP LOCKED}), so instances
 * running the job in parallel never send one notification twice at the same time and a slow client holds one
 * connection, not the whole batch. The account id is never logged.
 */
@Slf4j
@Component
public class ClientNotificationSender {
    static final int BATCH_SIZE = 50;
    static final Duration FIRST_RETRY_DELAY = Duration.ofMinutes(1);
    static final Duration MAX_RETRY_DELAY = Duration.ofHours(6);

    private final ClientNotificationRepository notificationRepo;
    private final RegisteredClientRepository clientRepository;
    private final SecurityEventTokenFactory tokenFactory;
    private final SecurityEventTransmitter transmitter;
    private final TransactionTemplate transactionTemplate;
    private final Duration maxAge;

    public ClientNotificationSender(ClientNotificationRepository notificationRepo, RegisteredClientRepository clientRepository,
                                    SecurityEventTokenFactory tokenFactory, SecurityEventTransmitter transmitter,
                                    PlatformTransactionManager transactionManager, RetentionProperties retention) {
        this.notificationRepo = notificationRepo;
        this.clientRepository = clientRepository;
        this.tokenFactory = tokenFactory;
        this.transmitter = transmitter;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.maxAge = retention.clientNotificationMaxAge();
    }

    @Scheduled(fixedDelayString = "${sekanko.client-notification.interval}",
            initialDelayString = "${sekanko.client-notification.interval}")
    public void sendDue() {
        Instant now = Instant.now();
        purgeExpired(now);
        Set<String> unreachableClients = new HashSet<>();
        for (UUID id : notificationRepo.findDueIds(now, BATCH_SIZE)) {
            transactionTemplate.executeWithoutResult(status -> notificationRepo.lockIfDue(id, now)
                    .filter(notification -> !unreachableClients.contains(notification.getClientId()))
                    .ifPresent(notification -> deliver(notification, unreachableClients)));
        }
    }

    private void purgeExpired(Instant now) {
        Integer purged = transactionTemplate.execute(status -> notificationRepo.deleteCreatedBefore(now.minus(maxAge)));
        if (purged != null && purged > 0) {
            log.warn("Gave up {} account deletion notifications older than {}", purged, maxAge);
        }
    }

    /**
     * @param unreachableClients gets the client id when the client could not be reached
     */
    private void deliver(ClientNotification notification, Set<String> unreachableClients) {
        String uri = SekankoClientSettings.notificationUri(clientRepository.findByClientId(notification.getClientId()));
        if (uri == null) {
            notificationRepo.delete(notification);
            log.info("Dropped an account deletion notification for client '{}': the client is gone, disabled or has "
                    + "no notification URI", notification.getClientId());
            return;
        }
        Instant now = Instant.now();
        try {
            transmitter.send(uri, tokenFactory.accountDeleted(notification, now));
            notificationRepo.delete(notification);
            log.info("Delivered an account deletion notification to client '{}'", notification.getClientId());
        } catch (RuntimeException e) {
            if (e instanceof ResourceAccessException) {
                unreachableClients.add(notification.getClientId());
            }
            failed(notification, StringUtils.abbreviate(e.getClass().getSimpleName() + ": " + e.getMessage(),
                    ClientNotification.MAX_ERROR), now);
        }
    }

    private void failed(ClientNotification notification, String error, Instant now) {
        notification.setAttempts(notification.getAttempts() + 1).setLastError(error);
        if (!now.isBefore(notification.getCreatedAt().plus(maxAge))) {
            notificationRepo.delete(notification);
            log.warn("Gave up an account deletion notification for client '{}' after {} attempts in {}, last error: {}",
                    notification.getClientId(), notification.getAttempts(), maxAge, error);
            return;
        }
        Instant next = now.plus(retryDelay(notification.getAttempts()));
        Instant deadline = notification.getCreatedAt().plus(maxAge);
        notification.setNextAttemptAt(next.isAfter(deadline) ? deadline : next);
        notificationRepo.save(notification);
        log.info("Account deletion notification for client '{}' failed (attempt {}), next at {}: {}",
                notification.getClientId(), notification.getAttempts(), notification.getNextAttemptAt(), error);
    }

    /**
     * @param attempts failed attempts so far; below 1 counts as 1
     */
    static Duration retryDelay(int attempts) {
        int doublings = Math.min(Math.max(attempts, 1) - 1, 30);
        Duration delay = FIRST_RETRY_DELAY.multipliedBy(1L << doublings);
        return delay.compareTo(MAX_RETRY_DELAY) > 0 ? MAX_RETRY_DELAY : delay;
    }
}
