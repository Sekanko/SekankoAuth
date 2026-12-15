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
import sekankodev.pl.sekankoauth.authserver.TokenProperties;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.user.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.UserRegistrationService;
import sekankodev.pl.sekankoauth.user.dto.RegisterRequest;
import sekankodev.pl.sekankoauth.user.exception.UserAlreadyExistsException;

import java.util.UUID;

/**
 * Seeds a test account and the sekanko-hub OAuth2 client for local development. sekanko-hub is a confidential
 * first-party client: PKCE is required like for every client, but the consent page is skipped (the user does not
 * need to approve our own application). Settings added later (scopes, client settings, token
 * settings) are applied to an existing client too.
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
    private static final String HUB_CLIENT_ID = "sekanko-hub";
    private static final String HUB_CLIENT_SECRET = "hub-secret";
    private static final String HUB_URL = "http://127.0.0.1:3000";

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
        RegisteredClient existing = registeredClientRepository.findByClientId(HUB_CLIENT_ID);
        if (existing == null) {
            registeredClientRepository.save(hubClient());
            log.info("OAuth2 client registered: {} / {}", HUB_CLIENT_ID, HUB_CLIENT_SECRET);
            return;
        }
        RegisteredClient updated = withCurrentSettings(RegisteredClient.from(existing)).build();
        if (!updated.equals(existing)) {
            registeredClientRepository.save(updated);
            log.info("OAuth2 client {} updated: scopes, post-logout redirect URI, client and token settings", HUB_CLIENT_ID);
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
                .postLogoutRedirectUri(HUB_URL + "/")
                .clientSettings(SekankoClientSettings.newClient().requireAuthorizationConsent(false).build())
                .tokenSettings(tokenProperties.toTokenSettings());
    }

    private RegisteredClient hubClient() {
        return withCurrentSettings(RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(HUB_CLIENT_ID)
                .clientSecret(passwordEncoder.encode(HUB_CLIENT_SECRET))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri(HUB_URL + "/login/oauth2/code/" + HUB_CLIENT_ID))
                .build();
    }
}
