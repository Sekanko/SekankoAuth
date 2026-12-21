package sekankodev.pl.sekankoauth.clientnotification;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import sekankodev.pl.sekankoauth.authserver.config.JwkProperties;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityEventTokenFactoryTest {

    @Test
    void accountDeletedIsSignedSetForTheClientAboutTheAccount() throws Exception {
        RSAKey signingKey = new RSAKeyGenerator(2048).keyID("sekanko-2026").generate();
        RSAKey otherKey = new RSAKeyGenerator(2048).keyID("sekanko-2025").generate();
        SecurityEventTokenFactory factory = new SecurityEventTokenFactory(
                new ImmutableJWKSet<>(new JWKSet(List.of(signingKey, otherKey))),
                new JwkProperties(null, "pw", List.of(new JwkProperties.Key("sekanko-2026", "pw"),
                        new JwkProperties.Key("sekanko-2025", "pw"))),
                AuthorizationServerSettings.builder().issuer("https://sekankodev.pl").build());
        UUID id = UUID.randomUUID();
        UUID subject = UUID.randomUUID();
        Instant issuedAt = Instant.parse("2026-12-16T10:00:00Z");

        String token = factory.accountDeleted(
                new ClientNotification().setId(id).setClientId("hoi4dle").setSubject(subject), issuedAt);

        SignedJWT jwt = SignedJWT.parse(token);
        assertThat(jwt.verify(new RSASSAVerifier(signingKey.toRSAPublicKey()))).isTrue();
        assertThat(jwt.getHeader().getType()).isEqualTo(new JOSEObjectType("secevent+jwt"));
        assertThat(jwt.getHeader().getKeyID()).isEqualTo("sekanko-2026");
        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        assertThat(claims.getIssuer()).isEqualTo("https://sekankodev.pl");
        assertThat(claims.getAudience()).containsExactly("hoi4dle");
        assertThat(claims.getIssueTime()).isEqualTo(Date.from(issuedAt));
        assertThat(claims.getJWTID()).isEqualTo(id.toString());
        assertThat(claims.getSubject()).isEqualTo(subject.toString());
        assertThat(claims.getJSONObjectClaim("events"))
                .isEqualTo(Map.of("https://schemas.sekankodev.pl/secevent/account-deleted", Map.of()));
        assertThat(claims.getExpirationTime()).isNull();
    }
}
