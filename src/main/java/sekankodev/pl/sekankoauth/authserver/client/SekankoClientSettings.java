package sekankodev.pl.sekankoauth.authserver.client;

import org.apache.commons.lang3.StringUtils;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

/**
 * SekankoAuth's own entries in the {@link ClientSettings} of a registered client (stored with the client in
 * oauth2_registered_client, so no schema change is needed), with typed accessors. The built-in settings
 * {@code requireAuthorizationConsent} and {@code requireProofKey} are used as they are.
 */
public final class SekankoClientSettings {
    /**
     * Role (authority name) a user must have to use the client; absent or blank means any user.
     */
    public static final String REQUIRED_ROLE = "sekanko.required-role";
    /**
     * A disabled client gets no new authorizations and no new tokens (refresh tokens stop working too).
     */
    public static final String DISABLED = "sekanko.disabled";

    private SekankoClientSettings() {
    }

    /**
     * Starting point for every new client: PKCE is required, also for confidential clients (it protects the
     * authorization code against interception whatever the client authentication). Consent is required unless
     * the caller turns it off for a first-party client.
     */
    public static ClientSettings.Builder newClient() {
        return ClientSettings.builder()
                .requireProofKey(true)
                .requireAuthorizationConsent(true);
    }

    /**
     * @return the role required by the client or {@code null} when none
     */
    public static String requiredRole(ClientSettings settings) {
        String role = settings.getSetting(REQUIRED_ROLE);
        return StringUtils.trimToNull(role);
    }

    public static boolean isDisabled(ClientSettings settings) {
        return Boolean.TRUE.equals(settings.<Boolean>getSetting(DISABLED));
    }
}
