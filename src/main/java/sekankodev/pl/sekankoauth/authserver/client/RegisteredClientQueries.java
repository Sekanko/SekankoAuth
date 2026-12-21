package sekankodev.pl.sekankoauth.authserver.client;

import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Objects;

/**
 * Listing of all registered clients, which {@link RegisteredClientRepository} does not offer: the client ids are read
 * with SQL, the clients themselves through the repository (so they are parsed exactly as everywhere else).
 */
@Repository
@RequiredArgsConstructor
public class RegisteredClientQueries {
    private static final String CLIENT_IDS = "SELECT client_id FROM oauth2_registered_client ORDER BY client_name, client_id";

    private final JdbcTemplate jdbcTemplate;
    private final RegisteredClientRepository clientRepository;

    /**
     * Every registered client, disabled ones included, by name.
     */
    public List<RegisteredClient> findAll() {
        return jdbcTemplate.queryForList(CLIENT_IDS, String.class).stream()
                .map(clientRepository::findByClientId)
                .filter(Objects::nonNull)
                .toList();
    }
}
