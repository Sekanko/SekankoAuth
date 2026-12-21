package sekankodev.pl.sekankoauth.security.passkey.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.management.JdbcPublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.JdbcUserCredentialRepository;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.security.web.webauthn.management.Webauthn4JRelyingPartyOperations;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;
import sekankodev.pl.sekankoauth.security.passkey.repository.PasskeyCredentialRepository;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.Set;

/**
 * Storage and relying party of the passkeys (WebAuthn), the second factor of the admin panel. The
 * {@code webAuthn()} configurer of {@link sekankodev.pl.sekankoauth.security.config.SecurityConfig} picks these beans up.
 * <p>
 * The relying party is the public address: its host is the rpId and its origin the only allowed one. A passkey is
 * bound to the rpId, so passkeys created locally (localhost) do not work on the production domain and the other way
 * round.
 */
@Configuration
public class PasskeyConfig {
    static final String RP_NAME = "SekankoAuth";

    @Bean
    public PublicKeyCredentialUserEntityRepository passkeyUserEntities(JdbcOperations jdbcOperations) {
        return new JdbcPublicKeyCredentialUserEntityRepository(jdbcOperations);
    }

    @Bean
    public UserCredentialRepository passkeyCredentials(
            JdbcOperations jdbcOperations,
            PublicKeyCredentialUserEntityRepository passkeyUserEntities,
            SekankoUserRepository userRepo,
            ApplicationEventPublisher eventPublisher
    ) {
        return new PasskeyCredentialRepository(
                new JdbcUserCredentialRepository(jdbcOperations), passkeyUserEntities, userRepo, eventPublisher);
    }

    @Bean
    public WebAuthnRelyingPartyOperations passkeyRelyingParty(
            PublicKeyCredentialUserEntityRepository passkeyUserEntities,
            UserCredentialRepository passkeyCredentials,
            @Value("${sekanko.public-url}") String publicUrl
    ) {
        UriComponents url = UriComponentsBuilder.fromUriString(publicUrl).build();
        PublicKeyCredentialRpEntity relyingParty = PublicKeyCredentialRpEntity.builder()
                .id(url.getHost())
                .name(RP_NAME)
                .build();
        return new Webauthn4JRelyingPartyOperations(
                passkeyUserEntities, passkeyCredentials, relyingParty, Set.of(origin(url)));
    }

    /**
     * Scheme, host and port (when given) - what the browser puts into {@code clientDataJSON.origin}.
     */
    static String origin(UriComponents url) {
        return url.getScheme() + "://" + url.getHost() + (url.getPort() == -1 ? "" : ":" + url.getPort());
    }
}
