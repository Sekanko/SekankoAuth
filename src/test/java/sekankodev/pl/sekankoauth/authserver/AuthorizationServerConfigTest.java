package sekankodev.pl.sekankoauth.authserver;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

/**
 * Uses the test-only keystore from src/test/resources (the same one as the "test" profile).
 */
class AuthorizationServerConfigTest {
    private static final String KEYSTORE_FILE = "test-jwt-keys.p12";
    private static final String KEYSTORE_PASSWORD = "test-password";
    private static final String KEY_ALIAS = "test-jwt";

    private AuthorizationServerConfig config;

    @BeforeEach
    void setUp() {
        config = new AuthorizationServerConfig();
        configureKeystore(KEYSTORE_FILE, KEYSTORE_PASSWORD, KEY_ALIAS, KEYSTORE_PASSWORD);
    }

    private void configureKeystore(String file, String storePassword, String alias, String keyPassword) {
        ReflectionTestUtils.setField(config, "keyStoreFile", file);
        ReflectionTestUtils.setField(config, "keyStorePassword", storePassword);
        ReflectionTestUtils.setField(config, "keyAlias", alias);
        ReflectionTestUtils.setField(config, "keyPassword", keyPassword);
    }

    private static List<JWK> allKeys(JWKSource<SecurityContext> source) throws Exception {
        return source.get(new JWKSelector(new JWKMatcher.Builder().build()), null);
    }

    @Nested
    class RegisteredClientRepositoryBean {

        @Test
        void storesClientsInDatabase() {
            assertThat(config.registeredClientRepository(mock(JdbcTemplate.class)))
                    .isInstanceOf(JdbcRegisteredClientRepository.class);
        }

        @Test
        void requiresJdbcTemplate() {
            assertThatIllegalArgumentException().isThrownBy(() -> config.registeredClientRepository(null));
        }
    }

    @Nested
    class AuthorizationServiceBean {

        @Test
        void storesAuthorizationsInDatabase() {
            assertThat(config.authorizationService(mock(JdbcTemplate.class), mock(RegisteredClientRepository.class)))
                    .isInstanceOf(JdbcOAuth2AuthorizationService.class);
        }

        @Test
        void requiresJdbcTemplate() {
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> config.authorizationService(null, mock(RegisteredClientRepository.class)));
        }

        @Test
        void requiresClientRepository() {
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> config.authorizationService(mock(JdbcTemplate.class), null));
        }
    }

    @Nested
    class AuthorizationConsentServiceBean {

        @Test
        void storesConsentsInDatabase() {
            assertThat(config.authorizationConsentService(mock(JdbcTemplate.class), mock(RegisteredClientRepository.class)))
                    .isInstanceOf(JdbcOAuth2AuthorizationConsentService.class);
        }

        @Test
        void requiresJdbcTemplate() {
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> config.authorizationConsentService(null, mock(RegisteredClientRepository.class)));
        }

        @Test
        void requiresClientRepository() {
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> config.authorizationConsentService(mock(JdbcTemplate.class), null));
        }
    }

    @Nested
    class JwkSource {

        @Test
        void loadsSingleRsaPrivateKeyFromKeystore() throws Exception {
            List<JWK> keys = allKeys(config.jwkSource());

            assertThat(keys).singleElement().isInstanceOfSatisfying(RSAKey.class, key -> {
                assertThat(key.isPrivate()).isTrue();
                assertThat(key.size()).isEqualTo(2048);
                // the alias becomes the "kid" header of issued tokens
                assertThat(key.getKeyID()).isEqualTo(KEY_ALIAS);
            });
        }

        @Test
        void loadsTheSameKeyEveryTime() throws Exception {
            // tokens must stay valid after a restart, so the key is read from the keystore, not generated
            RSAKey first = (RSAKey) allKeys(config.jwkSource()).getFirst();
            RSAKey second = (RSAKey) allKeys(config.jwkSource()).getFirst();

            // RSAKey.equals() also compares the KeyStore instance, so compare the key itself (RFC 7638 thumbprint)
            assertThat(second.computeThumbprint()).isEqualTo(first.computeThumbprint());
        }

        @Test
        void failsForMissingKeystoreFile() {
            configureKeystore("missing-keys.p12", KEYSTORE_PASSWORD, KEY_ALIAS, KEYSTORE_PASSWORD);

            assertThatThrownBy(() -> config.jwkSource()).isInstanceOf(FileNotFoundException.class);
        }

        @Test
        void failsForWrongKeystorePassword() {
            configureKeystore(KEYSTORE_FILE, "wrong-password", KEY_ALIAS, KEYSTORE_PASSWORD);

            assertThatThrownBy(() -> config.jwkSource()).isInstanceOf(IOException.class);
        }

        @Test
        void failsForWrongKeyPassword() {
            configureKeystore(KEYSTORE_FILE, KEYSTORE_PASSWORD, KEY_ALIAS, "wrong-password");

            assertThatThrownBy(() -> config.jwkSource())
                    .isInstanceOf(JOSEException.class)
                    .hasMessageContaining("bad pin");
        }

        @Test
        void failsForUnknownAlias() {
            configureKeystore(KEYSTORE_FILE, KEYSTORE_PASSWORD, "unknown-alias", KEYSTORE_PASSWORD);

            // RSAKey.load() returns null for an unknown alias; the startup error does not name the alias
            assertThatThrownBy(() -> config.jwkSource())
                    .isInstanceOf(NullPointerException.class)
                    .hasMessage("The JWK must not be null");
        }
    }

    @Nested
    class JwtDecoderBean {
        private JWKSource<SecurityContext> jwkSource;
        private JwtDecoder decoder;

        @BeforeEach
        void setUp() throws Exception {
            jwkSource = config.jwkSource();
            decoder = config.jwtDecoder(jwkSource);
        }

        private static String sign(JWKSource<SecurityContext> source, Instant issuedAt, Instant expiresAt) {
            JwtClaimsSet claims = JwtClaimsSet.builder()
                    .subject("88888888-8888-8888-8888-888888888888")
                    .claim("login", "johnny")
                    .issuedAt(issuedAt)
                    .expiresAt(expiresAt)
                    .build();
            JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(KEY_ALIAS).build();
            return new NimbusJwtEncoder(source).encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        }

        @Test
        void decodesTokenSignedWithServerKey() {
            Instant now = Instant.now();

            Jwt jwt = decoder.decode(sign(jwkSource, now, now.plus(5, ChronoUnit.MINUTES)));

            assertThat(jwt.getSubject()).isEqualTo("88888888-8888-8888-8888-888888888888");
            assertThat(jwt.getClaimAsString("login")).isEqualTo("johnny");
        }

        @Test
        void rejectsTokenSignedWithAnotherKey() throws Exception {
            // same "kid", different key - only the signature check can catch it
            RSAKey foreignKey = new RSAKeyGenerator(2048).keyID(KEY_ALIAS).generate();
            Instant now = Instant.now();
            String forged = sign(new ImmutableJWKSet<>(new JWKSet(foreignKey)),
                    now, now.plus(5, ChronoUnit.MINUTES));

            assertThatThrownBy(() -> decoder.decode(forged)).isInstanceOf(BadJwtException.class);
        }

        @Test
        void rejectsExpiredToken() {
            Instant past = Instant.now().minus(1, ChronoUnit.HOURS);

            String expired = sign(jwkSource, past, past.plus(5, ChronoUnit.MINUTES));

            assertThatThrownBy(() -> decoder.decode(expired)).isInstanceOf(JwtValidationException.class);
        }

        @Test
        void rejectsTamperedPayload() {
            Instant now = Instant.now();
            String[] parts = sign(jwkSource, now, now.plus(5, ChronoUnit.MINUTES)).split("\\.");
            String otherPayload = sign(jwkSource, now, now.plus(10, ChronoUnit.MINUTES)).split("\\.")[1];

            String tampered = parts[0] + "." + otherPayload + "." + parts[2];

            assertThatThrownBy(() -> decoder.decode(tampered)).isInstanceOf(BadJwtException.class);
        }

        @Test
        void rejectsMalformedToken() {
            assertThatThrownBy(() -> decoder.decode("not-a-jwt")).isInstanceOf(BadJwtException.class);
        }
    }
}
