package sekankodev.pl.sekankoauth.user.job;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.common.RetentionProperties;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.service.AccountDeletionService;

import java.time.Instant;
import java.util.List;

/**
 * Deletes accounts whose e-mail address was never confirmed (storage limitation, GDPR art. 5(1)(e)): such an
 * account has been restricted since the end of {@code sekanko.mail.verification.grace-period}, and it is deleted
 * after {@code sekanko.cleanup.unverified-account-ttl} more. Accounts linked to Discord are kept, they can log in
 * without an address. Sessions, authorizations and consents are removed by the {@link AccountDeletedEvent} listeners;
 * the event has no e-mail (the address is unverified), so nobody is notified at an address that may belong to
 * someone else. Runs with the other cleanup jobs ({@code sekanko.cleanup.cron}).
 * <p>
 * The age is that of the account ({@code createdAt}): there is no last-login column, and a restricted account cannot
 * use client applications anyway. Known consequence, kept on purpose: an account that is past the deadline and
 * still has an unconfirmed address is deleted at the next run once its Discord account is unlinked. Before that
 * the user can confirm the address on /account (it is allowed while restricted); refusing the unlink instead would
 * trap a user who wants to leave Discord.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class UnverifiedAccountCleanup {
    private final SekankoUserRepository userRepo;
    private final ApplicationEventPublisher eventPublisher;

    private final RetentionProperties retention;

    /**
     * One transaction: the events are delivered after its commit.
     */
    @Scheduled(cron = "${sekanko.cleanup.cron}")
    @Transactional
    public void deleteUnverified() {
        Instant createdBefore = Instant.now().minus(retention.verificationGracePeriod()).minus(retention.unverifiedAccountTtl());
        List<SekankoUser> accounts = userRepo.findUnverifiedCreatedBefore(createdBefore);
        for (SekankoUser account : accounts) {
            userRepo.delete(account);
            eventPublisher.publishEvent(new AccountDeletedEvent(account.getId(), account.getLogin(), account.verifiedEmail(), account.getDisplayName(), null, null));
            // like AccountDeletionService: the server log lists every deleted account (restoring a backup repeats them)
            log.info("Account {} '{}' deleted: e-mail address unconfirmed", account.getId(), account.getLogin());
        }
        if (!accounts.isEmpty()) {
            log.info("Deleted {} accounts with an e-mail address unconfirmed since before {}", accounts.size(), createdBefore);
        }
    }
}
