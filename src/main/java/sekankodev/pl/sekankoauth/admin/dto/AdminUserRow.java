package sekankodev.pl.sekankoauth.admin.dto;

import java.time.Instant;
import java.util.UUID;

/**
 * One account on the admin user list.
 *
 * @param admin         the account has the admin role (it cannot be blocked from the panel)
 * @param blockedReason why the account was blocked, {@code null} for an active account
 */
public record AdminUserRow(
        UUID id,
        String login,
        String username,
        String email,
        boolean emailVerified,
        boolean discordLinked,
        boolean enabled,
        boolean admin,
        Instant createdAt,
        String blockedReason
) {
}
