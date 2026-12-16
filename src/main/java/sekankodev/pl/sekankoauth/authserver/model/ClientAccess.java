package sekankodev.pl.sekankoauth.authserver.model;

import java.time.Instant;
import java.util.List;
import java.util.Set;

/**
 * What one user has granted to one client application: the scopes of the saved consent and the authorizations
 * (grants) issued to the client. Contains no token values.
 *
 * @param consentedScopes scopes of the saved consent, without the {@code SCOPE_} prefix; empty when the client
 *                        does not require consent
 */
public record ClientAccess(
        String clientId,
        String clientName,
        Set<String> consentedScopes,
        List<Grant> authorizations
) {
    /**
     * @param expiresAt when the last token of the grant expires; {@code null} for a grant without tokens
     */
    public record Grant(String grantType, Set<String> scopes, Instant issuedAt, Instant expiresAt) {
    }
}
