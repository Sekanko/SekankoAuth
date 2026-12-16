package sekankodev.pl.sekankoauth.clientnotification;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.authserver.config.JwkProperties;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Builds Security Event Tokens (RFC 8417) signed with the signing key of the tokens ({@link JwkProperties}), so
 * a client verifies them with the same JWKS ({@code /oauth2/jwks}) and issuer.
 */
@Component
public class SecurityEventTokenFactory {
    /**
     * The event of a deleted account; the client deletes all data of {@code sub}.
     */
    public static final String ACCOUNT_DELETED_EVENT = "https://schemas.sekankodev.pl/secevent/account-deleted";
    /**
     * {@code typ} header required for SETs by RFC 8417 section 2.3, so a SET cannot pass as another kind of JWT.
     */
    static final String TOKEN_TYPE = "secevent+jwt";

    private final JwtEncoder encoder;
    private final String signingKeyId;
    private final String issuer;

    public SecurityEventTokenFactory(JWKSource<SecurityContext> jwkSource, JwkProperties jwkProperties,
                                     AuthorizationServerSettings authorizationServerSettings) {
        this.encoder = new NimbusJwtEncoder(jwkSource);
        this.signingKeyId = jwkProperties.signingKeyId();
        this.issuer = authorizationServerSettings.getIssuer();
    }

    /**
     * @param notification its id becomes the {@code jti}, the client id the {@code aud}, the account id the {@code sub}
     */
    public String accountDeleted(ClientNotification notification, Instant issuedAt) {
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).type(TOKEN_TYPE).keyId(signingKeyId).build();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .audience(List.of(notification.getClientId()))
                .issuedAt(issuedAt)
                .id(notification.getId().toString())
                .subject(notification.getSubject().toString())
                .claim("events", Map.of(ACCOUNT_DELETED_EVENT, Map.of()))
                .build();
        return encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }
}
