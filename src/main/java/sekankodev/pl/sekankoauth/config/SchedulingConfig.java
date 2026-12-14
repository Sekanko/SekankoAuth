package sekankodev.pl.sekankoauth.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Enables {@code @Scheduled} (cleanup of expired tokens, {@code sekanko.cleanup.cron}). Every instance runs
 * the jobs; they only delete expired rows, so running them in parallel is harmless.
 */
@Configuration
@EnableScheduling
public class SchedulingConfig {
}
