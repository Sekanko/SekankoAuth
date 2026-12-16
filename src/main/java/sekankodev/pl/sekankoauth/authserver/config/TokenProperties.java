package sekankodev.pl.sekankoauth.authserver.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Duration;

/**
 * Token lifetimes for registered clients ({@code sekanko.authserver.token.*}). The settings are stored with each
 * client in oauth2_registered_client, so clients registered before a change keep the old ones until updated.
 *
 * @param accessTokenTtl       short, a leaked access token cannot be revoked (JWT, checked without the database)
 * @param refreshTokenTtl      how long the user stays logged in to a client without using it
 * @param authorizationCodeTtl from the redirect back to the client until it exchanges the code
 */
@ConfigurationProperties("sekanko.authserver.token")
public record TokenProperties(Duration accessTokenTtl, Duration refreshTokenTtl, Duration authorizationCodeTtl) {
    /**
     * Refresh tokens are rotated (single-use): a stolen one stops working as soon as the client uses its own.
     */
    public TokenSettings toTokenSettings() {
        return TokenSettings.builder()
                .accessTokenTimeToLive(accessTokenTtl)
                .refreshTokenTimeToLive(refreshTokenTtl)
                .authorizationCodeTimeToLive(authorizationCodeTtl)
                .reuseRefreshTokens(false)
                .build();
    }
}
