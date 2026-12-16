package sekankodev.pl.sekankoauth.authserver.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.authserver.event.ClientAccessRevokedEvent;

/**
 * Lets a user take back what it granted to one client application (the "connected applications" list on /account):
 * deletes the client's authorizations of the user, so its refresh tokens stop working, and the saved consent, so the
 * client has to ask again. Access tokens already issued stay valid until they expire (JWT).
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ClientAccessService {
    private final JdbcTemplate jdbcTemplate;
    private final RegisteredClientRepository clientRepository;
    private final OAuth2AuthorizationConsentService consentService;
    private final ApplicationEventPublisher eventPublisher;

    /**
     * @return {@code false} when the client does not exist; revoking access the user never gave is not an error
     */
    @Transactional
    public boolean revoke(String login, String clientId) {
        RegisteredClient client = clientRepository.findByClientId(clientId);
        if (client == null) {
            return false;
        }
        int authorizations = jdbcTemplate.update(
                "DELETE FROM oauth2_authorization WHERE principal_name = ? AND registered_client_id = ?",
                login, client.getId());
        OAuth2AuthorizationConsent consent = consentService.findById(client.getId(), login);
        if (consent != null) {
            consentService.remove(consent);
        }
        log.info("Access of client {} revoked by '{}' ({} authorizations, consent: {})",
                clientId, login, authorizations, consent != null);
        eventPublisher.publishEvent(new ClientAccessRevokedEvent(login, clientId, login));
        return true;
    }
}
