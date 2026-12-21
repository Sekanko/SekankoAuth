package sekankodev.pl.sekankoauth.authserver.config;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import sekankodev.pl.sekankoauth.authserver.service.UserClaimsTokenCustomizer;

import java.io.InputStream;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;

/**
 * OAuth2 Authorization Server infrastructure: JDBC storage of clients, authorizations and consents,
 * the RSA keys used to sign and verify tokens ({@link JwkProperties}) and token lifetimes for clients ({@link TokenProperties}). The issuer is
 * {@code spring.security.oauth2.authorizationserver.issuer}. The security filter chain is in
 * {@link sekankodev.pl.sekankoauth.security.config.SecurityConfig}.
 */
@Configuration
@EnableConfigurationProperties({TokenProperties.class, JwkProperties.class})
public class AuthorizationServerConfig {
    @Bean
    public RegisteredClientRepository registeredClientRepository(JdbcTemplate jdbcTemplate) {
        return new JdbcRegisteredClientRepository(jdbcTemplate);
    }

    @Bean
    public OAuth2AuthorizationService authorizationService(
            JdbcTemplate jdbcTemplate,
            RegisteredClientRepository registeredClientRepository
    ) {
        return new JdbcOAuth2AuthorizationService(jdbcTemplate, registeredClientRepository);
    }

    @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService(
            JdbcTemplate jdbcTemplate,
            RegisteredClientRepository registeredClientRepository
    ) {
        return new JdbcOAuth2AuthorizationConsentService(jdbcTemplate, registeredClientRepository);
    }

    /**
     * Every key of the keystore configuration goes to the JWKS; the signing one is chosen by the {@code kid} header
     * ({@link UserClaimsTokenCustomizer}), because the encoder refuses to pick among several keys on its own.
     */
    @Bean
    public JWKSource<SecurityContext> jwkSource(JwkProperties properties) throws Exception {
        return new ImmutableJWKSet<>(new JWKSet(loadKeys(properties)));
    }

    /**
     * Fails at startup, naming the alias, when a key is missing: a server that cannot sign must not start.
     */
    static List<JWK> loadKeys(JwkProperties properties) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream keyStoreStream = properties.keystore().getInputStream()) {
            keyStore.load(keyStoreStream, properties.keystorePassword().toCharArray());
        }
        List<JWK> keys = new ArrayList<>();
        for (JwkProperties.Key key : properties.keys()) {
            RSAKey rsaKey = RSAKey.load(keyStore, key.alias(), key.password().toCharArray());
            if (rsaKey == null) {
                throw new IllegalStateException("No RSA key with alias '" + key.alias() + "' in keystore "
                        + properties.keystore().getDescription() + " (sekanko.jwt.keys)");
            }
            keys.add(rsaKey);
        }
        return keys;
    }

    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }
}
