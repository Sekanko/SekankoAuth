package sekankodev.pl.sekankoauth.admin.dto;

import java.time.Instant;
import java.util.UUID;

/**
 * One account on the admin user list.
 *
 * @param admin the account has the admin role (it cannot be blocked from the panel)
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
        Instant createdAt
) {
}
