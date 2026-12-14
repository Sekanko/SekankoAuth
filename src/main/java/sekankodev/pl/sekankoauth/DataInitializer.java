package sekankodev.pl.sekankoauth;

import lombok.RequiredArgsConstructor;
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
import sekankodev.pl.sekankoauth.config.ProfileConfig;
import sekankodev.pl.sekankoauth.exceptions.UserAlreadyExistsException;
import sekankodev.pl.sekankoauth.records.RegisterRequest;
import sekankodev.pl.sekankoauth.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.service.SekankoUserDetailService;

import java.util.UUID;

@Component
@Profile(value = ProfileConfig.LOCAL)
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {
    private final SekankoUserDetailService userService;
    private final SekankoUserRepository userRepository;private final RegisteredClientRepository registeredClientRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public void run(String... args) throws Exception {
        initUser();
        initClient();
    }

    private void initUser(){
        if (!userRepository.existsByLogin("sekanko")) {

            RegisterRequest adminRequest = new RegisterRequest(
                    "sekanko",
                    "1234",
                    "sekanko",
                    "kontakt@sekanko.pl"
            );

            try {
                userService.register(adminRequest);
                IO.println("Test account created: sekanko / 1234");
            } catch (UserAlreadyExistsException e) {
                IO.println("Test account not created: " + e.getMessage());
            }
        } else {
            IO.println("User 'sekanko' exists. If it was previously created, use 'sekanko' as login and '1234' as password.");
        }
    }

    private void initClient(){
        RegisteredClient existing = registeredClientRepository.findByClientId("sekanko-hub");
        if (existing != null && !existing.getScopes().contains(OidcScopes.EMAIL)) {
            registeredClientRepository.save(RegisteredClient.from(existing).scope(OidcScopes.EMAIL).build());
            IO.println("OAuth2 Client sekanko-hub: added scope 'email'");
        }
        if (existing == null) {

            RegisteredClient hubClient = RegisteredClient.withId(UUID.randomUUID().toString())
                    .clientId("sekanko-hub")
                    .clientSecret(passwordEncoder.encode("hub-secret"))
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                    .redirectUri("http://127.0.0.1:3000/login/oauth2/code/sekanko-hub")
                    .scope(OidcScopes.OPENID)
                    .scope(OidcScopes.PROFILE)
                    .scope(OidcScopes.EMAIL)
                    .clientSettings(ClientSettings.builder().requireAuthorizationConsent(true).build())
                    .build();

            registeredClientRepository.save(hubClient);
            IO.println("OAuth2 Client registered: sekanko-hub / hub-secret");
        }
    }
}
