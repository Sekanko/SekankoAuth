package sekankodev.pl.sekankoauth.admin.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.stereotype.Service;
import sekankodev.pl.sekankoauth.admin.dto.AdminClientForm;
import sekankodev.pl.sekankoauth.admin.dto.AdminClientRow;
import sekankodev.pl.sekankoauth.authserver.config.TokenProperties;
import sekankodev.pl.sekankoauth.clientnotification.NotificationAddressPolicy;
import sekankodev.pl.sekankoauth.authserver.client.OAuthClientChangedEvent;
import sekankodev.pl.sekankoauth.authserver.client.RegisteredClientQueries;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.common.util.SecureTokens;
import sekankodev.pl.sekankoauth.role.RoleRepository;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * OAuth2 client management of the admin panel, over the JDBC {@link RegisteredClientRepository}.
 * <p>
 * New clients get the authorization code and refresh token grants, PKCE ({@link SekankoClientSettings#newClient()})
 * and the configured token lifetimes. A confidential client gets a generated secret, stored BCrypt-encoded; the
 * plain value is returned once, to be shown to the administrator, and is never logged or recorded. Editing keeps the id,
 * the secret and the token settings. There is no deletion: a disabled client gets no new authorizations and its
 * refresh tokens stop working, and deleting would leave authorizations and consents behind (and pending account
 * deletion notifications: a client that is disabled or has no notification URI is dropped from them at delivery).
 * Every change is published as {@link OAuthClientChangedEvent} (recorded in the security event log).
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AdminClientService {
    public static final Pattern CLIENT_ID = Pattern.compile("[a-z0-9-]{3,50}");
    /**
     * {@code <resource>.<permission>}: the resource becomes an audience of the access token.
     */
    public static final Pattern CUSTOM_SCOPE = Pattern.compile("[a-z0-9-]+\\.[a-z0-9-]+");
    static final int MAX_NAME_LENGTH = 100;
    private static final Set<String> LOCAL_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");

    public record FieldProblem(String field, String messageKey) {
    }

    public enum Status { SAVED, INVALID, NOT_FOUND }

    /**
     * @param problems what is wrong with the form, empty unless {@code INVALID}; nothing was saved then
     * @param secret   the generated secret of a new confidential client, {@code null} otherwise
     */
    public record SaveResult(Status status, List<FieldProblem> problems, String secret) {
    }

    /**
     * @param secret the new secret, {@code null} unless {@code RESET}
     */
    public record SecretResult(SecretStatus status, String secret) {
    }

    public enum SecretStatus { RESET, NOT_FOUND, PUBLIC_CLIENT }

    private final RegisteredClientRepository clientRepository;
    private final RegisteredClientQueries clientQueries;
    private final SekankoUserRepository userRepo;
    private final RoleRepository roleRepo;
    private final PasswordEncoder passwordEncoder;
    private final TokenProperties tokenProperties;
    private final ApplicationEventPublisher eventPublisher;
    private final NotificationAddressPolicy notificationAddressPolicy;

    public List<AdminClientRow> list() {
        return clientQueries.findAll().stream().map(AdminClientService::toRow).toList();
    }

    /**
     * The form for editing a client.
     */
    public Optional<AdminClientForm> find(String clientId) {
        return Optional.ofNullable(clientRepository.findByClientId(clientId)).map(AdminClientService::toForm);
    }

    public SaveResult create(AdminClientForm form, String adminLogin) {
        List<FieldProblem> problems = validate(form, null);
        if (!problems.isEmpty()) {
            return new SaveResult(Status.INVALID, problems, null);
        }
        String secret = form.isConfidential() ? SecureTokens.newToken() : null;
        RegisteredClient.Builder builder = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(form.getClientId())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .tokenSettings(tokenProperties.toTokenSettings());
        if (secret != null) {
            builder.clientSecret(passwordEncoder.encode(secret))
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        } else {
            builder.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
        }
        clientRepository.save(applyForm(builder, SekankoClientSettings.newClient(), form).build());
        recordChange(form.getClientId(), secret != null ? "created (confidential)" : "created (public)", adminLogin);
        return new SaveResult(Status.SAVED, List.of(), secret);
    }

    public SaveResult update(String clientId, AdminClientForm form, String adminLogin) {
        RegisteredClient existing = clientRepository.findByClientId(clientId);
        if (existing == null) {
            return new SaveResult(Status.NOT_FOUND, List.of(), null);
        }
        List<FieldProblem> problems = validate(form, clientId);
        if (!problems.isEmpty()) {
            return new SaveResult(Status.INVALID, problems, null);
        }
        ClientSettings.Builder settings = ClientSettings.withSettings(existing.getClientSettings().getSettings())
                .requireProofKey(true);
        clientRepository.save(applyForm(RegisteredClient.from(existing), settings, form).build());
        recordChange(clientId, "updated", adminLogin);
        return new SaveResult(Status.SAVED, List.of(), null);
    }

    /**
     * Generates a new secret; the old one stops working at once.
     */
    public SecretResult resetSecret(String clientId, String adminLogin) {
        RegisteredClient existing = clientRepository.findByClientId(clientId);
        if (existing == null) {
            return new SecretResult(SecretStatus.NOT_FOUND, null);
        }
        if (existing.getClientSecret() == null) {
            return new SecretResult(SecretStatus.PUBLIC_CLIENT, null);
        }
        String secret = SecureTokens.newToken();
        clientRepository.save(RegisteredClient.from(existing).clientSecret(passwordEncoder.encode(secret)).build());
        recordChange(clientId, "secret reset", adminLogin);
        return new SecretResult(SecretStatus.RESET, secret);
    }

    /**
     * @return {@code false} when the client does not exist
     */
    public boolean setDisabled(String clientId, boolean disabled, String adminLogin) {
        RegisteredClient existing = clientRepository.findByClientId(clientId);
        if (existing == null) {
            return false;
        }
        ClientSettings settings = ClientSettings.withSettings(existing.getClientSettings().getSettings())
                .setting(SekankoClientSettings.DISABLED, disabled)
                .build();
        clientRepository.save(RegisteredClient.from(existing).clientSettings(settings).build());
        recordChange(clientId, disabled ? "disabled" : "enabled", adminLogin);
        return true;
    }

    /**
     * @param editedClientId the id of the client being edited, {@code null} when creating (the id comes from the form)
     */
    List<FieldProblem> validate(AdminClientForm form, String editedClientId) {
        List<FieldProblem> problems = new ArrayList<>();
        List<RegisteredClient> clients = clientQueries.findAll();
        if (editedClientId == null) {
            String clientId = StringUtils.defaultString(form.getClientId());
            if (!CLIENT_ID.matcher(clientId).matches()) {
                problems.add(new FieldProblem("clientId", "admin.clients.error.clientId"));
            } else if (clientRepository.findByClientId(clientId) != null) {
                problems.add(new FieldProblem("clientId", "admin.clients.error.clientIdTaken"));
            } else if (userRepo.existsByLogin(clientId)) {
                // the subject of a token is a login or a client id: one name for both could be confused (see ClientIdReservedLogins)
                problems.add(new FieldProblem("clientId", "admin.clients.error.clientIdIsLogin"));
            } else if (isScopeResourceOfAnyClient(clientId, clients)) {
                // the audience of a token is a client id or the resource of a scope: one name for both would let a client's token pass as another's
                problems.add(new FieldProblem("clientId", "admin.clients.error.clientIdIsResource"));
            }
        }
        String name = StringUtils.strip(form.getClientName());
        if (StringUtils.isEmpty(name) || name.length() > MAX_NAME_LENGTH) {
            problems.add(new FieldProblem("clientName", "admin.clients.error.clientName"));
        }
        List<String> redirectUris = lines(form.getRedirectUris());
        if (redirectUris.isEmpty()) {
            problems.add(new FieldProblem("redirectUris", "admin.clients.error.redirectUrisRequired"));
        } else if (!redirectUris.stream().allMatch(AdminClientService::isAllowedUri)) {
            problems.add(new FieldProblem("redirectUris", "admin.clients.error.uri"));
        }
        if (!lines(form.getPostLogoutRedirectUris()).stream().allMatch(AdminClientService::isAllowedUri)) {
            problems.add(new FieldProblem("postLogoutRedirectUris", "admin.clients.error.uri"));
        }
        List<String> customScopes = words(form.getCustomScopes());
        if (!customScopes.stream().allMatch(scope -> CUSTOM_SCOPE.matcher(scope).matches())) {
            problems.add(new FieldProblem("customScopes", "admin.clients.error.scope"));
        } else {
            String ownClientId = editedClientId != null ? editedClientId : StringUtils.defaultString(form.getClientId());
            Set<String> otherClientIds = clients.stream().map(RegisteredClient::getClientId)
                    .filter(id -> !id.equals(ownClientId)).collect(Collectors.toSet());
            if (customScopes.stream().anyMatch(scope -> otherClientIds.contains(resourceOf(scope)))) {
                problems.add(new FieldProblem("customScopes", "admin.clients.error.scopeResourceIsClient"));
            }
        }
        String notificationUri = StringUtils.strip(form.getAccountDeletionNotificationUri());
        if (StringUtils.isNotEmpty(notificationUri) && !isAllowedUri(notificationUri)) {
            problems.add(new FieldProblem("accountDeletionNotificationUri", "admin.clients.error.notificationUri"));
        } else if (StringUtils.isNotEmpty(notificationUri)
                && !notificationAddressPolicy.isAllowed(URI.create(notificationUri).getHost())) {
            problems.add(new FieldProblem("accountDeletionNotificationUri", "admin.clients.error.notificationUriAddress"));
        }
        String role = StringUtils.strip(form.getRequiredRole());
        if (StringUtils.isNotEmpty(role) && roleRepo.findByName(role).isEmpty()) {
            problems.add(new FieldProblem("requiredRole", "admin.clients.error.role"));
        }
        return problems;
    }

    private static boolean isScopeResourceOfAnyClient(String clientId, List<RegisteredClient> clients) {
        return clients.stream().flatMap(client -> client.getScopes().stream())
                .filter(scope -> CUSTOM_SCOPE.matcher(scope).matches())
                .anyMatch(scope -> resourceOf(scope).equals(clientId));
    }

    private static String resourceOf(String customScope) {
        return customScope.substring(0, customScope.indexOf('.'));
    }

    /**
     * Redirect and notification URIs must be absolute, without a fragment or user info, over https; plain http only
     * for a local development address.
     */
    static boolean isAllowedUri(String value) {
        try {
            URI uri = new URI(value);
            if (!uri.isAbsolute() || uri.getFragment() != null || uri.getUserInfo() != null || uri.getHost() == null) {
                return false;
            }
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            return scheme.equals("https") || (scheme.equals("http") && LOCAL_HOSTS.contains(uri.getHost().toLowerCase(Locale.ROOT)));
        } catch (URISyntaxException e) {
            return false;
        }
    }

    private RegisteredClient.Builder applyForm(RegisteredClient.Builder builder, ClientSettings.Builder settings, AdminClientForm form) {
        Set<String> scopes = new LinkedHashSet<>();
        scopes.add(OidcScopes.OPENID);
        if (form.isProfileScope()) {
            scopes.add(OidcScopes.PROFILE);
        }
        if (form.isEmailScope()) {
            scopes.add(OidcScopes.EMAIL);
        }
        scopes.addAll(words(form.getCustomScopes()));
        String role = StringUtils.trimToNull(form.getRequiredRole());
        String notificationUri = StringUtils.trimToNull(form.getAccountDeletionNotificationUri());
        settings.requireAuthorizationConsent(form.isRequireConsent())
                .settings(map -> {
                    if (role == null) {
                        map.remove(SekankoClientSettings.REQUIRED_ROLE);
                    } else {
                        map.put(SekankoClientSettings.REQUIRED_ROLE, role);
                    }
                    if (notificationUri == null) {
                        map.remove(SekankoClientSettings.ACCOUNT_DELETION_NOTIFICATION_URI);
                    } else {
                        map.put(SekankoClientSettings.ACCOUNT_DELETION_NOTIFICATION_URI, notificationUri);
                    }
                    map.put(SekankoClientSettings.DISABLED, form.isDisabled());
                });
        return builder
                .clientName(StringUtils.strip(form.getClientName()))
                .redirectUris(uris -> replace(uris, lines(form.getRedirectUris())))
                .postLogoutRedirectUris(uris -> replace(uris, lines(form.getPostLogoutRedirectUris())))
                .scopes(current -> replace(current, scopes))
                .clientSettings(settings.build());
    }

    private static void replace(Set<String> target, Collection<String> values) {
        target.clear();
        target.addAll(values);
    }

    private static AdminClientRow toRow(RegisteredClient client) {
        return new AdminClientRow(client.getClientId(), client.getClientName(), client.getClientSecret() != null,
                SekankoClientSettings.isDisabled(client.getClientSettings()), client.getScopes(),
                SekankoClientSettings.requiredRole(client.getClientSettings()),
                SekankoClientSettings.accountDeletionNotificationUri(client.getClientSettings()));
    }

    private static AdminClientForm toForm(RegisteredClient client) {
        Set<String> custom = new LinkedHashSet<>(client.getScopes());
        custom.removeAll(Set.of(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL));
        return new AdminClientForm(
                client.getClientId(), client.getClientName(), client.getClientSecret() != null,
                String.join("\n", client.getRedirectUris()), String.join("\n", client.getPostLogoutRedirectUris()),
                StringUtils.defaultString(SekankoClientSettings.accountDeletionNotificationUri(client.getClientSettings())),
                client.getScopes().contains(OidcScopes.PROFILE), client.getScopes().contains(OidcScopes.EMAIL),
                String.join("\n", custom), client.getClientSettings().isRequireAuthorizationConsent(),
                StringUtils.defaultString(SekankoClientSettings.requiredRole(client.getClientSettings())),
                SekankoClientSettings.isDisabled(client.getClientSettings()));
    }

    private static List<String> lines(String text) {
        return Arrays.stream(StringUtils.defaultString(text).split("\\R"))
                .map(StringUtils::strip)
                .filter(StringUtils::isNotEmpty)
                .distinct()
                .toList();
    }

    private static List<String> words(String text) {
        return Arrays.stream(StringUtils.defaultString(text).split("[\\s,]+"))
                .filter(StringUtils::isNotEmpty)
                .distinct()
                .toList();
    }

    private void recordChange(String clientId, String change, String adminLogin) {
        log.info("OAuth2 client change by '{}': {} {}", adminLogin, change, clientId);
        eventPublisher.publishEvent(new OAuthClientChangedEvent(clientId, change, adminLogin));
    }
}
