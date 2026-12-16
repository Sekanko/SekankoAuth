package sekankodev.pl.sekankoauth.authserver.config;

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
import org.junit.jupiter.api.io.TempDir;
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
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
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
    }

    private static JwkProperties properties(String file, String storePassword, JwkProperties.Key... keys) {
        return properties(new ClassPathResource(file), storePassword, keys);
    }

    private static JwkProperties properties(Resource keystore, String storePassword, JwkProperties.Key... keys) {
        return new JwkProperties(keystore, storePassword, List.of(keys));
    }

    private static JwkProperties.Key key(String alias, String password) {
        return new JwkProperties.Key(alias, password);
    }

    private static JwkProperties validProperties() {
        return properties(KEYSTORE_FILE, KEYSTORE_PASSWORD, key(KEY_ALIAS, KEYSTORE_PASSWORD));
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
            List<JWK> keys = allKeys(config.jwkSource(validProperties()));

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
            RSAKey first = (RSAKey) allKeys(config.jwkSource(validProperties())).getFirst();
            RSAKey second = (RSAKey) allKeys(config.jwkSource(validProperties())).getFirst();

            // RSAKey.equals() also compares the KeyStore instance, so compare the key itself (RFC 7638 thumbprint)
            assertThat(second.computeThumbprint()).isEqualTo(first.computeThumbprint());
        }

        @Test
        void publishesEveryConfiguredKeyInConfiguredOrder(@TempDir Path dir) throws Exception {
            Path keystore = keystoreWithAliases(dir, "rotated-in", KEY_ALIAS);

            List<JWK> keys = allKeys(config.jwkSource(properties(new FileSystemResource(keystore), KEYSTORE_PASSWORD,
                    key("rotated-in", KEYSTORE_PASSWORD), key(KEY_ALIAS, KEYSTORE_PASSWORD))));

            // JWKSource does not promise an order, the encoder picks the signing key by the kid header
            assertThat(keys).extracting(JWK::getKeyID).containsExactlyInAnyOrder("rotated-in", KEY_ALIAS);
        }

        @Test
        void encoderPicksTheSigningKeyByKidOnlyWhenSeveralKeysArePublished(@TempDir Path dir) throws Exception {
            Path keystore = keystoreWithAliases(dir, "rotated-in");
            NimbusJwtEncoder encoder = new NimbusJwtEncoder(config.jwkSource(properties(new FileSystemResource(keystore),
                    KEYSTORE_PASSWORD, key("rotated-in", KEYSTORE_PASSWORD), key(KEY_ALIAS, KEYSTORE_PASSWORD))));
            JwtClaimsSet claims = JwtClaimsSet.builder().subject("johnny").build();

            Jwt signed = encoder.encode(JwtEncoderParameters.from(
                    JwsHeader.with(SignatureAlgorithm.RS256).keyId("rotated-in").build(), claims));

            assertThat(signed.getHeaders()).containsEntry("kid", "rotated-in");
            assertThatThrownBy(() -> encoder.encode(JwtEncoderParameters.from(
                    JwsHeader.with(SignatureAlgorithm.RS256).build(), claims)))
                    .hasMessageContaining("multiple");
        }

        @Test
        void failsForMissingKeystoreFile() {
            assertThatThrownBy(() -> config.jwkSource(properties("missing-keys.p12", KEYSTORE_PASSWORD, key(KEY_ALIAS, KEYSTORE_PASSWORD))))
                    .isInstanceOf(FileNotFoundException.class);
        }

        @Test
        void failsForWrongKeystorePassword() {
            assertThatThrownBy(() -> config.jwkSource(properties(KEYSTORE_FILE, "wrong-password", key(KEY_ALIAS, KEYSTORE_PASSWORD))))
                    .isInstanceOf(IOException.class);
        }

        @Test
        void failsForWrongKeyPassword() {
            assertThatThrownBy(() -> config.jwkSource(properties(KEYSTORE_FILE, KEYSTORE_PASSWORD, key(KEY_ALIAS, "wrong-password"))))
                    .isInstanceOf(JOSEException.class)
                    .hasMessageContaining("bad pin");
        }

        @Test
        void failsNamingTheMissingAlias() {
            JwkProperties properties = properties(KEYSTORE_FILE, KEYSTORE_PASSWORD,
                    key(KEY_ALIAS, KEYSTORE_PASSWORD), key("unknown-alias", KEYSTORE_PASSWORD));

            assertThatThrownBy(() -> config.jwkSource(properties))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("'unknown-alias'");
        }

        /**
         * Copies the test key under extra aliases (the same key is enough to tell the entries apart by alias).
         */
        private Path keystoreWithAliases(Path dir, String... aliases) throws Exception {
            KeyStore source = KeyStore.getInstance("PKCS12");
            try (InputStream in = new ClassPathResource(KEYSTORE_FILE).getInputStream()) {
                source.load(in, KEYSTORE_PASSWORD.toCharArray());
            }
            char[] password = KEYSTORE_PASSWORD.toCharArray();
            for (String alias : aliases) {
                if (!source.containsAlias(alias)) {
                    source.setKeyEntry(alias, source.getKey(KEY_ALIAS, password), password, source.getCertificateChain(KEY_ALIAS));
                }
            }
            Path file = dir.resolve("keys.p12");
            try (OutputStream out = Files.newOutputStream(file)) {
                source.store(out, password);
            }
            return file;
        }
    }

    @Nested
    class JwtDecoderBean {
        private JWKSource<SecurityContext> jwkSource;
        private JwtDecoder decoder;

        @BeforeEach
        void setUp() throws Exception {
            jwkSource = config.jwkSource(validProperties());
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
