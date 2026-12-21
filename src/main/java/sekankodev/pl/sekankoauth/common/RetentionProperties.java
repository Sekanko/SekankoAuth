package sekankodev.pl.sekankoauth.common;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * The periods that decide how long data and restrictions live, read in several places (cleanup jobs, e-mail
 * verification, notification delivery, the privacy policy), so they are bound once. The keys keep their names:
 * {@code sekanko.mail.verification.grace-period}, {@code sekanko.cleanup.unverified-account-ttl},
 * {@code sekanko.audit.retention}, {@code sekanko.client-notification.max-age} and {@code sekanko.backup.retention};
 * use the accessors below, not the nested records.
 *
 * @param mail               {@code sekanko.mail.*}
 * @param cleanup            {@code sekanko.cleanup.*} (only the account TTL; the cron and other TTLs are read where
 *                           they are used)
 * @param audit              {@code sekanko.audit.*}
 * @param clientNotification {@code sekanko.client-notification.*} (only the max age; the interval is read by the job)
 * @param backup             {@code sekanko.backup.*}
 */
@ConfigurationProperties("sekanko")
public record RetentionProperties(Mail mail, Cleanup cleanup, Audit audit, ClientNotification clientNotification,
                                  Backup backup) {
    public record Mail(Verification verification) {
    }

    /**
     * @param gracePeriod how long a new account may use client applications before confirming its e-mail address
     */
    public record Verification(Duration gracePeriod) {
    }

    /**
     * @param unverifiedAccountTtl how long an account with an unconfirmed address is kept after the grace period
     */
    public record Cleanup(Duration unverifiedAccountTtl) {
    }

    /**
     * @param retention how long security events are kept
     */
    public record Audit(Duration retention) {
    }

    /**
     * @param maxAge how long an account deletion notification (with the id of the deleted account) is kept for delivery
     */
    public record ClientNotification(Duration maxAge) {
    }

    /**
     * @param retention how long database backups are kept (the backup job uses the same variable)
     */
    public record Backup(Duration retention) {
    }

    public static RetentionProperties of(Duration verificationGracePeriod, Duration unverifiedAccountTtl,
                                         Duration auditRetention, Duration clientNotificationMaxAge,
                                         Duration backupRetention) {
        return new RetentionProperties(
                new Mail(new Verification(verificationGracePeriod)),
                new Cleanup(unverifiedAccountTtl),
                new Audit(auditRetention),
                new ClientNotification(clientNotificationMaxAge),
                new Backup(backupRetention));
    }

    public Duration verificationGracePeriod() {
        return mail.verification().gracePeriod();
    }

    public Duration unverifiedAccountTtl() {
        return cleanup.unverifiedAccountTtl();
    }

    public Duration auditRetention() {
        return audit.retention();
    }

    public Duration clientNotificationMaxAge() {
        return clientNotification.maxAge();
    }

    public Duration backupRetention() {
        return backup.retention();
    }
}
