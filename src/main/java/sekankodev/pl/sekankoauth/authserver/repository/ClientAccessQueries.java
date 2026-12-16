package sekankodev.pl.sekankoauth.authserver.repository;

import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.StringUtils;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import sekankodev.pl.sekankoauth.authserver.model.ClientAccess;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Read-only view of what a user (the principal name = login) has granted to client applications, grouped by client.
 * The authorization server keeps this data in plain tables (oauth2_authorization, oauth2_authorization_consent),
 * so it is read with SQL; token values are never selected.
 */
@Repository
@RequiredArgsConstructor
public class ClientAccessQueries {
    static final String SCOPE_PREFIX = "SCOPE_";

    private static final String CONSENTS = """
            SELECT c.id AS registered_client_id, c.client_id, c.client_name, k.authorities AS scopes
            FROM oauth2_authorization_consent k
            JOIN oauth2_registered_client c ON c.id = k.registered_client_id
            WHERE k.principal_name = ?
            ORDER BY c.client_name
            """;
    /**
     * GREATEST skips NULLs, so the grant expires with its longest-living token.
     */
    private static final String AUTHORIZATIONS = """
            SELECT c.id AS registered_client_id, c.client_id, c.client_name, a.authorization_grant_type,
                   a.authorized_scopes AS scopes, a.created_at,
                   GREATEST(a.authorization_code_expires_at, a.access_token_expires_at, a.oidc_id_token_expires_at,
                            a.refresh_token_expires_at, a.user_code_expires_at, a.device_code_expires_at) AS expires_at
            FROM oauth2_authorization a
            JOIN oauth2_registered_client c ON c.id = a.registered_client_id
            WHERE a.principal_name = ?
            ORDER BY c.client_name, a.created_at
            """;

    private final JdbcTemplate jdbcTemplate;

    /**
     * One entry per client the user has a consent or an authorization for, ordered by client name.
     */
    public List<ClientAccess> findByPrincipal(String login) {
        Map<String, ClientAccess> byClient = new LinkedHashMap<>();
        for (ConsentRow consent : jdbcTemplate.query(CONSENTS, ClientAccessQueries::consentRow, login)) {
            byClient.put(consent.registeredClientId(), new ClientAccess(
                    consent.clientId(), consent.clientName(), consent.scopes(), new ArrayList<>()));
        }
        for (AuthorizationRow row : jdbcTemplate.query(AUTHORIZATIONS, ClientAccessQueries::authorizationRow, login)) {
            byClient.computeIfAbsent(row.registeredClientId(), id -> new ClientAccess(
                            row.clientId(), row.clientName(), Set.of(), new ArrayList<>()))
                    .authorizations().add(row.grant());
        }
        return List.copyOf(byClient.values());
    }

    record ConsentRow(String registeredClientId, String clientId, String clientName, Set<String> scopes) {
    }

    record AuthorizationRow(String registeredClientId, String clientId, String clientName, ClientAccess.Grant grant) {
    }

    private static ConsentRow consentRow(ResultSet rs, int rowNum) throws SQLException {
        return new ConsentRow(rs.getString("registered_client_id"), rs.getString("client_id"),
                rs.getString("client_name"), scopes(rs.getString("scopes")));
    }

    private static AuthorizationRow authorizationRow(ResultSet rs, int rowNum) throws SQLException {
        ClientAccess.Grant grant = new ClientAccess.Grant(
                rs.getString("authorization_grant_type"), scopes(rs.getString("scopes")),
                instant(rs.getTimestamp("created_at")), instant(rs.getTimestamp("expires_at")));
        return new AuthorizationRow(rs.getString("registered_client_id"), rs.getString("client_id"),
                rs.getString("client_name"), grant);
    }

    /**
     * Comma-separated; consent authorities carry the {@code SCOPE_} prefix, authorization scopes do not.
     */
    static Set<String> scopes(String commaSeparated) {
        if (StringUtils.isBlank(commaSeparated)) {
            return Set.of();
        }
        Set<String> scopes = new LinkedHashSet<>();
        Arrays.stream(commaSeparated.split(","))
                .map(String::strip)
                .filter(StringUtils::isNotEmpty)
                .map(scope -> StringUtils.removeStart(scope, SCOPE_PREFIX))
                .forEach(scopes::add);
        return scopes;
    }

    private static Instant instant(Timestamp timestamp) {
        return timestamp == null ? null : timestamp.toInstant();
    }
}
