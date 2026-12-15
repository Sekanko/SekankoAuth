package sekankodev.pl.sekankoauth.gdpr;

import sekankodev.pl.sekankoauth.authserver.ClientAccess;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Everything the service stores about one user (GDPR art. 15 and 20), serialized to JSON as it is. Deliberately
 * without the password hash and without token values.
 */
public record PersonalDataExport(
        Instant exportedAt,
        Account account,
        Set<String> roles,
        List<ClientAccess> clientApplications,
        List<SecurityEventEntry> securityEvents
) {
    public record Account(
            UUID id,
            String login,
            String username,
            String email,
            boolean emailVerified,
            String pendingEmail,
            String discordId,
            String nickname,
            String discordAvatarHash,
            boolean enabled,
            String blockedReason,
            Instant blockedAt,
            Instant createdAt,
            String termsVersion,
            Instant termsAcceptedAt
    ) {
    }

    public record SecurityEventEntry(String type, Instant at, String ip, String userAgent, String details) {
    }
}
