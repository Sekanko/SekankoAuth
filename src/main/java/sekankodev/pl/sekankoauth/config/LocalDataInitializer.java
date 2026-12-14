package sekankodev.pl.sekankoauth.config;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.user.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.UserRegistrationService;
import sekankodev.pl.sekankoauth.user.dto.RegisterRequest;
import sekankodev.pl.sekankoauth.user.exception.UserAlreadyExistsException;

import java.util.UUID;

/**
 * Seeds a test account and the sekanko-hub OAuth2 client for local development.
 */
@Slf4j
@Component
@Profile(Profiles.LOCAL)
@RequiredArgsConstructor
public class LocalDataInitializer implements CommandLineRunner {
    private static final String TEST_LOGIN = "sekanko";
    private static final String TEST_PASSWORD = "1234";
    private static final String HUB_CLIENT_ID = "sekanko-hub";
    private static final String HUB_CLIENT_SECRET = "hub-secret";

    private final UserRegistrationService registrationService;
    private final SekankoUserRepository userRepository;
    private final RegisteredClientRepository registeredClientRepository;
    private final PasswordEncoder passwordEncoder;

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
            registrationService.register(new RegisterRequest(TEST_LOGIN, TEST_PASSWORD, TEST_LOGIN, "kontakt@sekanko.pl"));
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
        } else if (!existing.getScopes().contains(OidcScopes.EMAIL)) {
            registeredClientRepository.save(RegisteredClient.from(existing).scope(OidcScopes.EMAIL).build());
            log.info("OAuth2 client {}: added scope '{}'", HUB_CLIENT_ID, OidcScopes.EMAIL);
        }
    }

    private RegisteredClient hubClient() {
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(HUB_CLIENT_ID)
                .clientSecret(passwordEncoder.encode(HUB_CLIENT_SECRET))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri("http://127.0.0.1:3000/login/oauth2/code/" + HUB_CLIENT_ID)
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope(OidcScopes.EMAIL)
                .clientSettings(ClientSettings.builder().requireAuthorizationConsent(true).build())
                .build();
    }
}
