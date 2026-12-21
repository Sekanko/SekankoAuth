package sekankodev.pl.sekankoauth.config;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.authserver.config.TokenProperties;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.service.UserRegistrationService;
import sekankodev.pl.sekankoauth.user.dto.RegisterRequest;
import sekankodev.pl.sekankoauth.user.exception.UserAlreadyExistsException;

import java.util.List;
import java.util.UUID;

/**
 * Seeds a test account and the hoi4dle OAuth2 client for local development. hoi4dle is a confidential
 * first-party client: PKCE is required like for every client, but the consent page is skipped (the user does not
 * need to approve our own application). Settings added later (scopes, URIs, client settings, token
 * settings) are applied to an existing client too.
 * <p>
 * The app is registered under both loopback names: Auth.js builds the redirect URI from the address the browser used,
 * and {@code next dev} advertises localhost while other tools use 127.0.0.1.
 */
@Slf4j
@Component
@Profile(Profiles.LOCAL)
// before AdminBootstrap (unordered), which needs the test account
@Order(0)
@RequiredArgsConstructor
public class LocalDataInitializer implements CommandLineRunner {
    private static final String TEST_LOGIN = "sekanko";
    private static final String TEST_PASSWORD = "1234";
    private static final String HOIDLE_CLIENT_ID = "hoi4dle";
    private static final String HOIDLE_CLIENT_SECRET = "hoi4dle-secret";
    private static final List<String> HOIDLE_URLS = List.of("http://127.0.0.1:3000", "http://localhost:3000");
    private static final String HOIDLE_CALLBACK_PATH = "/api/auth/callback/sekanko";

    private final UserRegistrationService registrationService;
    private final SekankoUserRepository userRepository;
    private final RegisteredClientRepository registeredClientRepository;
    private final PasswordEncoder passwordEncoder;
    private final TokenProperties tokenProperties;

    @Override
    public void run(String... args) {
        initUser();
        initClient();
    }

    private void initUser() {
        if (userRepository.existsByLogin(TEST_LOGIN)) {
            log.info("User '{}' exists. If it was created by this initializer, log in with '{}' / '{}'.",
                    TEST_LOGIN, TEST_LOGIN, TEST_PASSWORD);
            return;
        }
        try {
            registrationService.register(new RegisterRequest(TEST_LOGIN, TEST_PASSWORD, TEST_LOGIN, "kontakt@sekankodev.pl", true));
            log.info("Test account created: {} / {}", TEST_LOGIN, TEST_PASSWORD);
        } catch (UserAlreadyExistsException e) {
            log.warn("Test account not created: {}", e.getMessage());
        }
    }

    private void initClient() {
        RegisteredClient existing = registeredClientRepository.findByClientId(HOIDLE_CLIENT_ID);
        if (existing == null) {
            registeredClientRepository.save(hoidleClient());
            log.info("OAuth2 client registered: {} / {}", HOIDLE_CLIENT_ID, HOIDLE_CLIENT_SECRET);
            return;
        }
        RegisteredClient updated = withCurrentSettings(RegisteredClient.from(existing)).build();
        if (!updated.equals(existing)) {
            registeredClientRepository.save(updated);
            log.info("OAuth2 client {} updated: scopes, URIs, client and token settings", HOIDLE_CLIENT_ID);
        }
    }

    /**
     * Settings added after the client was first registered; applied to an existing client too
     * (id and secret are kept).
     */
    private RegisteredClient.Builder withCurrentSettings(RegisteredClient.Builder client) {
        return client
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope(OidcScopes.EMAIL)
                .redirectUris(uris -> HOIDLE_URLS.forEach(url -> uris.add(url + HOIDLE_CALLBACK_PATH)))
                .postLogoutRedirectUris(uris -> HOIDLE_URLS.forEach(url -> uris.add(url + "/")))
                .clientSettings(SekankoClientSettings.newClient().requireAuthorizationConsent(false).build())
                .tokenSettings(tokenProperties.toTokenSettings());
    }

    private RegisteredClient hoidleClient() {
        return withCurrentSettings(RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(HOIDLE_CLIENT_ID)
                .clientSecret(passwordEncoder.encode(HOIDLE_CLIENT_SECRET))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN))
                .build();
    }
}
