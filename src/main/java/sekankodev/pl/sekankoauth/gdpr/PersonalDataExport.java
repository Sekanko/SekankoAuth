package sekankodev.pl.sekankoauth.gdpr;

import sekankodev.pl.sekankoauth.authserver.model.ClientAccess;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Everything the service stores about one user (GDPR art. 15 and 20), serialized to JSON as it is. Deliberately
 * without the password hash and without token values. Passkeys come without their public key (useless to the owner,
 * the private key never leaves their device).
 */
public record PersonalDataExport(
        Instant exportedAt,
        Account account,
        Set<String> roles,
        List<ClientAccess> clientApplications,
        List<Passkey> passkeys,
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

    /**
     * @param credentialId base64url
     */
    public record Passkey(String credentialId, String label, Instant created, Instant lastUsed) {
    }

    public record SecurityEventEntry(String type, Instant at, String ip, String userAgent, String details) {
    }
}
