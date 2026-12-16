package sekankodev.pl.sekankoauth.authserver.job;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;

/**
 * Removes rows of oauth2_authorization that can no longer be used (Spring never deletes them itself):
 * <ul>
 *     <li>expired: every token has expired. GREATEST skips NULLs, so a row is removed only after its longest-living
 *     token (usually the refresh token) expires;</li>
 *     <li>abandoned: no token at all (e.g. an authorization request left on the consent page), older than
 *     {@code sekanko.cleanup.abandoned-authorization-ttl}. The age comes from {@code created_at}, a column
 *     added by migration 011 and filled by the database.</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ExpiredAuthorizationCleanup {
    private static final String LATEST_EXPIRY = """
            GREATEST(authorization_code_expires_at, access_token_expires_at, oidc_id_token_expires_at,
                     refresh_token_expires_at, user_code_expires_at, device_code_expires_at)""";
    private static final String DELETE_EXPIRED =
            "DELETE FROM oauth2_authorization WHERE " + LATEST_EXPIRY + " < ?";
    private static final String DELETE_ABANDONED =
            "DELETE FROM oauth2_authorization WHERE " + LATEST_EXPIRY + " IS NULL AND created_at < ?";

    private final JdbcTemplate jdbcTemplate;

    @Value("${sekanko.cleanup.abandoned-authorization-ttl}")
    private Duration abandonedTtl;

    /**
     * The expiry columns are timestamps without time zone written by JdbcOAuth2AuthorizationService as
     * {@link Timestamp}, so the dates are passed the same way instead of using the database clock.
     */
    @Scheduled(cron = "${sekanko.cleanup.cron}")
    public void deleteExpired() {
        Instant now = Instant.now();
        int expired = jdbcTemplate.update(DELETE_EXPIRED, Timestamp.from(now));
        int abandoned = jdbcTemplate.update(DELETE_ABANDONED, Timestamp.from(now.minus(abandonedTtl)));
        if (expired + abandoned > 0) {
            log.info("Removed {} expired and {} abandoned OAuth2 authorizations", expired, abandoned);
        }
    }
}
