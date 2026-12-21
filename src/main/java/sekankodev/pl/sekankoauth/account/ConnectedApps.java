package sekankodev.pl.sekankoauth.account;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.authserver.model.ClientAccess;
import sekankodev.pl.sekankoauth.authserver.repository.ClientAccessQueries;
import sekankodev.pl.sekankoauth.authserver.controller.ScopeDescriptions;
import sekankodev.pl.sekankoauth.authserver.controller.ScopeDescriptions.ScopeView;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * The "connected applications" list of an account for the account page and the administrator's user page.
 */
@Component
@RequiredArgsConstructor
public class ConnectedApps {
    private static final DateTimeFormatter DATE_FORMAT = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm");

    private final ClientAccessQueries clientAccessQueries;
    private final ScopeDescriptions scopeDescriptions;

    @Value("${sekanko.mail.time-zone}")
    private ZoneId timeZone;

    /**
     * @param lastAuthorized formatted date of the newest authorization, {@code null} when only a consent is left
     */
    public record ConnectedApp(String clientId, String name, List<ScopeView> scopes, String lastAuthorized) {
    }

    public List<ConnectedApp> forLogin(String login, Locale locale) {
        return clientAccessQueries.findByPrincipal(login).stream()
                .map(access -> toConnectedApp(access, locale))
                .toList();
    }

    private ConnectedApp toConnectedApp(ClientAccess access, Locale locale) {
        Set<String> scopes = new LinkedHashSet<>(access.consentedScopes());
        access.authorizations().forEach(grant -> scopes.addAll(grant.scopes()));
        Instant lastAuthorized = access.authorizations().stream()
                .map(ClientAccess.Grant::issuedAt)
                .filter(Objects::nonNull)
                .max(Comparator.naturalOrder())
                .orElse(null);
        return new ConnectedApp(access.clientId(), access.clientName(), scopeDescriptions.describe(scopes, locale),
                lastAuthorized == null ? null : DATE_FORMAT.format(lastAuthorized.atZone(timeZone)));
    }
}
