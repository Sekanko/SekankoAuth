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
 * Seeds a test account and the OAuth2 clients of our own applications for local development. They are confidential
 * first-party clients: PKCE is required like for every client, but the consent page is skipped (the user does not
 * need to approve our own application). Settings added later (scopes, URIs, client settings, token
 * settings) are applied to an existing client too.
 * <p>
 * hoi4dle is registered under both loopback names: Auth.js builds the redirect URI from the address the browser used,
 * and {@code next dev} advertises localhost while other tools use 127.0.0.1. VeniceVote always uses its configured
 * address.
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
    private static final List<LocalClient> CLIENTS = List.of(
            new LocalClient("hoi4dle", "hoi4dle-secret",
                    List.of("http://127.0.0.1:3000", "http://localhost:3000"), "/api/auth/callback/sekanko",
                    List.of(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL)),
            new LocalClient("venicevote", "venicevote-secret",
                    List.of("http://localhost:4200"), "/api/auth/callback",
                    List.of(OidcScopes.OPENID, OidcScopes.PROFILE)));

    private final UserRegistrationService registrationService;
    private final SekankoUserRepository userRepository;
    private final RegisteredClientRepository registeredClientRepository;
    private final PasswordEncoder passwordEncoder;
    private final TokenProperties tokenProperties;

    @Override
    public void run(String... args) {
        initUser();
        CLIENTS.forEach(this::initClient);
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

    private void initClient(LocalClient local) {
        RegisteredClient existing = registeredClientRepository.findByClientId(local.id());
        if (existing == null) {
            registeredClientRepository.save(newClient(local));
            log.info("OAuth2 client registered: {} / {}", local.id(), local.secret());
            return;
        }
        RegisteredClient updated = withCurrentSettings(RegisteredClient.from(existing), local).build();
        if (!updated.equals(existing)) {
            registeredClientRepository.save(updated);
            log.info("OAuth2 client {} updated: scopes, URIs, client and token settings", local.id());
        }
    }

    /**
     * Settings added after the client was first registered; applied to an existing client too
     * (id and secret are kept).
     */
    private RegisteredClient.Builder withCurrentSettings(RegisteredClient.Builder client, LocalClient local) {
        return client
                .scopes(scopes -> scopes.addAll(local.scopes()))
                .redirectUris(uris -> local.urls().forEach(url -> uris.add(url + local.callbackPath())))
                .postLogoutRedirectUris(uris -> local.urls().forEach(url -> uris.add(url + "/")))
                .clientSettings(SekankoClientSettings.newClient().requireAuthorizationConsent(false).build())
                .tokenSettings(tokenProperties.toTokenSettings());
    }

    private RegisteredClient newClient(LocalClient local) {
        return withCurrentSettings(RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(local.id())
                .clientSecret(passwordEncoder.encode(local.secret()))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN), local)
                .build();
    }

    private record LocalClient(String id, String secret, List<String> urls, String callbackPath, List<String> scopes) {
    }
}
