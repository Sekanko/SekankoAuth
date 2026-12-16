package sekankodev.pl.sekankoauth.audit.job;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import sekankodev.pl.sekankoauth.audit.repository.SecurityEventRepository;
import sekankodev.pl.sekankoauth.common.RetentionProperties;

/**
 * Removes security events older than {@code sekanko.audit.retention} (storage limitation, GDPR art. 5(1)(e)).
 * Runs with the other cleanup jobs ({@code sekanko.cleanup.cron}).
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SecurityEventCleanup {
    private final SecurityEventRepository eventRepo;

    private final RetentionProperties retention;

    @Scheduled(cron = "${sekanko.cleanup.cron}")
    @Transactional
    public void deleteExpired() {
        int deleted = eventRepo.deleteOlderThan(Instant.now().minus(retention.auditRetention()));
        if (deleted > 0) {
            log.info("Removed {} security events older than {}", deleted, retention.auditRetention());
        }
    }
}
