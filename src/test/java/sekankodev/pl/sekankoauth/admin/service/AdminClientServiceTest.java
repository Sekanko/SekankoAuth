package sekankodev.pl.sekankoauth.admin.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.FieldProblem;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.SaveResult;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.SecretResult;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.SecretStatus;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.Status;
import sekankodev.pl.sekankoauth.admin.dto.AdminClientForm;
import sekankodev.pl.sekankoauth.admin.dto.AdminClientRow;
import sekankodev.pl.sekankoauth.authserver.config.TokenProperties;
import sekankodev.pl.sekankoauth.clientnotification.NotificationAddressPolicy;
import sekankodev.pl.sekankoauth.authserver.client.OAuthClientChangedEvent;
import sekankodev.pl.sekankoauth.authserver.client.RegisteredClientQueries;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.role.RoleRepository;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AdminClientServiceTest {
    @Mock
    private RegisteredClientRepository clientRepository;
    @Mock
    private RegisteredClientQueries clientQueries;
    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private RoleRepository roleRepo;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @Mock
    private NotificationAddressPolicy addressPolicy;

    private AdminClientService service;

    @BeforeEach
    void setUp() {
        service = new AdminClientService(clientRepository, clientQueries, userRepo, roleRepo, passwordEncoder,
                new TokenProperties(Duration.ofMinutes(15), Duration.ofDays(30), Duration.ofMinutes(5)), eventPublisher,
                addressPolicy);
        lenient().when(addressPolicy.isAllowed(anyString())).thenReturn(true);
    }

    private static AdminClientForm form(String clientId, boolean confidential) {
        return new AdminClientForm(clientId, "Moja aplikacja", confidential, "https://app.example.com/callback\n",
                "https://app.example.com/", "", true, false, "", true, "", false);
    }

    private static RegisteredClient existingClient(String secret) {
        RegisteredClient.Builder builder = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("my-app").clientName("Stara nazwa")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://old.example.com/cb")
                .scope("openid")
                .clientSettings(SekankoClientSettings.newClient().build());
        if (secret == null) {
            builder.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
        } else {
            builder.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC).clientSecret(secret);
        }
        return builder.build();
    }

    private static RegisteredClient clientWithScopes(String clientId, String... scopes) {
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientId).clientName(clientId)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .redirectUri("https://old.example.com/cb")
                .scopes(set -> set.addAll(List.of(scopes)))
                .build();
    }

    /**
     * The clients in the database: listed by {@link RegisteredClientQueries}, each one also found by its id.
     */
    private void stubClientsInDb(RegisteredClient... clients) {
        when(clientQueries.findAll()).thenReturn(List.of(clients));
        for (RegisteredClient client : clients) {
            lenient().when(clientRepository.findByClientId(client.getClientId())).thenReturn(client);
        }
    }

    private RegisteredClient savedClient() {
        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(clientRepository).save(captor.capture());
        return captor.getValue();
    }

    @Nested
    class Create {

        @Test
        void savesConfidentialClientWithEncodedSecretAndReturnsPlainSecretOnce() {
            when(passwordEncoder.encode(anyString())).thenAnswer(call -> "{enc}" + call.getArgument(0));

            SaveResult result = service.create(form("my-app", true), "root");

            assertThat(result.status()).isEqualTo(Status.SAVED);
            assertThat(result.secret()).isNotBlank();
            RegisteredClient saved = savedClient();
            assertThat(saved.getClientId()).isEqualTo("my-app");
            assertThat(saved.getClientSecret()).isEqualTo("{enc}" + result.secret());
            assertThat(saved.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
            assertThat(saved.getAuthorizationGrantTypes())
                    .containsExactlyInAnyOrder(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN);
            assertThat(saved.getScopes()).containsExactlyInAnyOrder("openid", "profile");
            assertThat(saved.getRedirectUris()).containsExactly("https://app.example.com/callback");
            assertThat(saved.getPostLogoutRedirectUris()).containsExactly("https://app.example.com/");
            assertThat(saved.getClientSettings().isRequireProofKey()).isTrue();
            assertThat(saved.getClientSettings().isRequireAuthorizationConsent()).isTrue();
            assertThat(saved.getTokenSettings().getAccessTokenTimeToLive()).isEqualTo(Duration.ofMinutes(15));
            assertThat(saved.getTokenSettings().isReuseRefreshTokens()).isFalse();
        }

        @Test
        void savesPublicClientWithoutSecret() {
            SaveResult result = service.create(form("my-app", false), "root");

            assertThat(result.secret()).isNull();
            RegisteredClient saved = savedClient();
            assertThat(saved.getClientSecret()).isNull();
            assertThat(saved.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
            assertThat(saved.getClientSettings().isRequireProofKey()).isTrue();
        }

        @Test
        void storesCustomScopesRoleNotificationUriAndDisabledFlag() {
            when(roleRepo.findByName("ROLE_ADMIN")).thenReturn(Optional.of(new Role()));
            AdminClientForm form = new AdminClientForm("my-app", "App", false, "http://localhost:3000/cb", "", " https://app.example.com/events ",
                    false, true, "hub.read, hub.write\nbilling.view", false, "ROLE_ADMIN", true);

            service.create(form, "root");

            RegisteredClient saved = savedClient();
            assertThat(saved.getScopes()).containsExactlyInAnyOrder("openid", "email", "hub.read", "hub.write", "billing.view");
            assertThat(saved.getClientSettings().isRequireAuthorizationConsent()).isFalse();
            assertThat(SekankoClientSettings.requiredRole(saved.getClientSettings())).isEqualTo("ROLE_ADMIN");
            assertThat(SekankoClientSettings.accountDeletionNotificationUri(saved.getClientSettings()))
                    .isEqualTo("https://app.example.com/events");
            assertThat(SekankoClientSettings.isDisabled(saved.getClientSettings())).isTrue();
        }

        @Test
        void recordsTheChangeWithoutTheSecret() {
            when(passwordEncoder.encode(anyString())).thenReturn("hash");

            SaveResult result = service.create(form("my-app", true), "root");

            verify(eventPublisher).publishEvent(new OAuthClientChangedEvent("my-app", "created (confidential)", "root"));
            assertThat(result.secret()).isNotNull();
        }

        @Test
        void savesNothingWhenInvalid() {
            SaveResult result = service.create(form("X", true), "root");

            assertThat(result.status()).isEqualTo(Status.INVALID);
            assertThat(result.problems()).containsExactly(new FieldProblem("clientId", "admin.clients.error.clientId"));
            verify(clientRepository, never()).save(any());
            verify(eventPublisher, never()).publishEvent(any(Object.class));
        }
    }

    @Nested
    class Validate {

        @Test
        void acceptsValidForm() {
            assertThat(service.validate(form("my-app", true), null)).isEmpty();
        }

        @ParameterizedTest
        @ValueSource(strings = {"ab", "My-App", "my_app", "my app", "ż-app", "-"})
        void rejectsBadClientId(String clientId) {
            assertThat(service.validate(form(clientId, true), null))
                    .containsExactly(new FieldProblem("clientId", "admin.clients.error.clientId"));
        }

        @Test
        void rejectsTooLongClientId() {
            assertThat(service.validate(form("a".repeat(51), true), null)).hasSize(1);
        }

        @Test
        void rejectsTakenClientId() {
            when(clientRepository.findByClientId("my-app")).thenReturn(existingClient(null));

            assertThat(service.validate(form("my-app", true), null))
                    .containsExactly(new FieldProblem("clientId", "admin.clients.error.clientIdTaken"));
        }

        @Test
        void rejectsClientIdEqualToUserLogin() {
            when(userRepo.existsByLogin("johnny")).thenReturn(true);

            assertThat(service.validate(form("johnny", true), null))
                    .containsExactly(new FieldProblem("clientId", "admin.clients.error.clientIdIsLogin"));
        }

        @Test
        void rejectsClientIdEqualToResourceOfAnotherClientsScope() {
            stubClientsInDb(clientWithScopes("other-app", "openid", "hub.read"));

            assertThat(service.validate(form("hub", true), null))
                    .containsExactly(new FieldProblem("clientId", "admin.clients.error.clientIdIsResource"));
        }

        @Test
        void rejectsCustomScopeWhoseResourceIsAnotherClientsId() {
            stubClientsInDb(clientWithScopes("hub", "openid"));
            AdminClientForm form = new AdminClientForm("my-app", "App", true, "https://a.example.com/cb", "", "", true, true,
                    "hub.read", true, "", false);

            assertThat(service.validate(form, null))
                    .containsExactly(new FieldProblem("customScopes", "admin.clients.error.scopeResourceIsClient"));
        }

        @Test
        void allowsCustomScopeWhoseResourceIsTheClientsOwnIdWhenEditing() {
            stubClientsInDb(clientWithScopes("my-app", "openid"));
            AdminClientForm form = new AdminClientForm(null, "App", true, "https://a.example.com/cb", "", "", true, true,
                    "my-app.read", true, "", false);

            assertThat(service.validate(form, "my-app")).isEmpty();
        }

        @Test
        void rejectsCustomScopeWhoseResourceIsAnotherClientsIdWhenEditing() {
            stubClientsInDb(clientWithScopes("my-app", "openid"), clientWithScopes("hub", "openid"));
            AdminClientForm form = new AdminClientForm(null, "App", true, "https://a.example.com/cb", "", "", true, true,
                    "hub.read", true, "", false);

            assertThat(service.validate(form, "my-app"))
                    .containsExactly(new FieldProblem("customScopes", "admin.clients.error.scopeResourceIsClient"));
        }

        @Test
        void allowsCustomScopeWhoseResourceIsTheNewClientsOwnId() {
            AdminClientForm form = new AdminClientForm("my-app", "App", true, "https://a.example.com/cb", "", "", true, true,
                    "my-app.read", true, "", false);

            assertThat(service.validate(form, null)).isEmpty();
        }

        @Test
        void allowsSeveralClientsToShareAResource() {
            stubClientsInDb(clientWithScopes("other-app", "openid", "hub.read"));
            AdminClientForm form = new AdminClientForm("my-app", "App", true, "https://a.example.com/cb", "", "", true, true,
                    "hub.write", true, "", false);

            assertThat(service.validate(form, null)).isEmpty();
        }

        @Test
        void ignoresClientIdWhenEditing() {
            assertThat(service.validate(form(null, true), "my-app")).isEmpty();
        }

        @Test
        void requiresName() {
            AdminClientForm form = new AdminClientForm("my-app", "  ", true, "https://a.example.com/cb", "", "", true, true, "", true, "", false);

            assertThat(service.validate(form, null)).containsExactly(new FieldProblem("clientName", "admin.clients.error.clientName"));
        }

        @Test
        void requiresAtLeastOneRedirectUri() {
            AdminClientForm form = new AdminClientForm("my-app", "App", true, " \n ", "", "", true, true, "", true, "", false);

            assertThat(service.validate(form, null))
                    .containsExactly(new FieldProblem("redirectUris", "admin.clients.error.redirectUrisRequired"));
        }

        @Test
        void rejectsBadRedirectAndPostLogoutUris() {
            AdminClientForm form = new AdminClientForm("my-app", "App", true, "https://a.example.com/cb\nhttp://evil.example.com/cb",
                    "/relative", "", true, true, "", true, "", false);

            assertThat(service.validate(form, null)).containsExactly(
                    new FieldProblem("redirectUris", "admin.clients.error.uri"),
                    new FieldProblem("postLogoutRedirectUris", "admin.clients.error.uri"));
        }

        @Test
        void rejectsBadCustomScopes() {
            AdminClientForm form = new AdminClientForm("my-app", "App", true, "https://a.example.com/cb", "", "", true, true,
                    "hub.read nodot Hub.Read", true, "", false);

            assertThat(service.validate(form, null)).containsExactly(new FieldProblem("customScopes", "admin.clients.error.scope"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"http://app.example.com/events", "/events", "https://app.example.com/events#x",
                "https://user@app.example.com/events"})
        void rejectsBadNotificationUri(String uri) {
            AdminClientForm form = form("my-app", true);
            form.setAccountDeletionNotificationUri(uri);

            assertThat(service.validate(form, null))
                    .containsExactly(new FieldProblem("accountDeletionNotificationUri", "admin.clients.error.notificationUri"));
        }

        @Test
        void rejectsNotificationUriOfNonPublicHost() {
            when(addressPolicy.isAllowed("internal.example.com")).thenReturn(false);
            AdminClientForm form = form("my-app", true);
            form.setAccountDeletionNotificationUri("https://internal.example.com/events");

            assertThat(service.validate(form, null)).containsExactly(
                    new FieldProblem("accountDeletionNotificationUri", "admin.clients.error.notificationUriAddress"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"https://app.example.com/events", "http://localhost:3000/api/events", " "})
        void acceptsHttpsLocalHttpOrNoNotificationUri(String uri) {
            AdminClientForm form = form("my-app", true);
            form.setAccountDeletionNotificationUri(uri);

            assertThat(service.validate(form, null)).isEmpty();
        }

        @Test
        void rejectsUnknownRole() {
            when(roleRepo.findByName("ROLE_NOPE")).thenReturn(Optional.empty());
            AdminClientForm form = new AdminClientForm("my-app", "App", true, "https://a.example.com/cb", "", "", true, true, "", true,
                    "ROLE_NOPE", false);

            assertThat(service.validate(form, null)).containsExactly(new FieldProblem("requiredRole", "admin.clients.error.role"));
        }
    }

    @Nested
    class IsAllowedUri {

        @ParameterizedTest
        @ValueSource(strings = {
                "https://app.example.com/callback", "https://app.example.com:8443/cb?x=1", "http://localhost:3000/cb",
                "http://127.0.0.1:3000/cb", "http://[::1]:3000/cb", "HTTPS://App.Example.com/cb"})
        void acceptsHttpsAndLocalHttp(String uri) {
            assertThat(AdminClientService.isAllowedUri(uri)).isTrue();
        }

        @ParameterizedTest
        @ValueSource(strings = {
                "http://app.example.com/cb", "ftp://app.example.com/cb", "myapp://callback", "/callback", "callback",
                "https://app.example.com/cb#frag", "https://user:pw@app.example.com/cb", "https:///cb", "javascript:alert(1)",
                "http://localhost.evil.com/cb", "https://exa mple.com"})
        void rejectsOtherUris(String uri) {
            assertThat(AdminClientService.isAllowedUri(uri)).isFalse();
        }
    }

    @Nested
    class Update {

        @Test
        void keepsIdAndSecretAndTokenSettingsAndAppliesTheForm() {
            RegisteredClient existing = existingClient("{enc}secret");
            when(clientRepository.findByClientId("my-app")).thenReturn(existing);

            SaveResult result = service.update("my-app", form("ignored", false), "root");

            assertThat(result.status()).isEqualTo(Status.SAVED);
            assertThat(result.secret()).isNull();
            RegisteredClient saved = savedClient();
            assertThat(saved.getId()).isEqualTo(existing.getId());
            assertThat(saved.getClientId()).isEqualTo("my-app");
            assertThat(saved.getClientSecret()).isEqualTo("{enc}secret");
            assertThat(saved.getTokenSettings()).isEqualTo(existing.getTokenSettings());
            assertThat(saved.getClientName()).isEqualTo("Moja aplikacja");
            assertThat(saved.getRedirectUris()).containsExactly("https://app.example.com/callback");
            assertThat(saved.getScopes()).containsExactlyInAnyOrder("openid", "profile");
            assertThat(saved.getClientSettings().isRequireProofKey()).isTrue();
            verify(eventPublisher).publishEvent(new OAuthClientChangedEvent("my-app", "updated", "root"));
        }

        @Test
        void removesRequiredRoleWhenFormIsEmpty() {
            RegisteredClient existing = RegisteredClient.from(existingClient(null))
                    .clientSettings(SekankoClientSettings.newClient().setting(SekankoClientSettings.REQUIRED_ROLE, "ROLE_ADMIN").build())
                    .build();
            when(clientRepository.findByClientId("my-app")).thenReturn(existing);

            service.update("my-app", form(null, false), "root");

            assertThat(SekankoClientSettings.requiredRole(savedClient().getClientSettings())).isNull();
        }

        @Test
        void removesNotificationUriWhenFormIsEmpty() {
            RegisteredClient existing = RegisteredClient.from(existingClient(null))
                    .clientSettings(SekankoClientSettings.newClient()
                            .setting(SekankoClientSettings.ACCOUNT_DELETION_NOTIFICATION_URI, "https://old.example.com/events").build())
                    .build();
            when(clientRepository.findByClientId("my-app")).thenReturn(existing);

            service.update("my-app", form(null, false), "root");

            assertThat(savedClient().getClientSettings().getSettings())
                    .doesNotContainKey(SekankoClientSettings.ACCOUNT_DELETION_NOTIFICATION_URI);
        }

        @Test
        void reportsUnknownClient() {
            when(clientRepository.findByClientId("nope")).thenReturn(null);

            assertThat(service.update("nope", form(null, false), "root").status()).isEqualTo(Status.NOT_FOUND);

            verify(clientRepository, never()).save(any());
        }

        @Test
        void savesNothingWhenInvalid() {
            when(clientRepository.findByClientId("my-app")).thenReturn(existingClient(null));
            AdminClientForm form = new AdminClientForm(null, "", false, "https://a.example.com/cb", "", "", true, true, "", true, "", false);

            SaveResult result = service.update("my-app", form, "root");

            assertThat(result.status()).isEqualTo(Status.INVALID);
            verify(clientRepository, never()).save(any());
        }
    }

    @Nested
    class ResetSecret {

        @Test
        void storesNewEncodedSecretAndReturnsItOnce() {
            RegisteredClient existing = existingClient("{enc}old");
            when(clientRepository.findByClientId("my-app")).thenReturn(existing);
            when(passwordEncoder.encode(anyString())).thenAnswer(call -> "{enc}" + call.getArgument(0));

            SecretResult result = service.resetSecret("my-app", "root");

            assertThat(result.status()).isEqualTo(SecretStatus.RESET);
            RegisteredClient saved = savedClient();
            assertThat(saved.getId()).isEqualTo(existing.getId());
            assertThat(saved.getClientSecret()).isEqualTo("{enc}" + result.secret()).isNotEqualTo("{enc}old");
            verify(eventPublisher).publishEvent(new OAuthClientChangedEvent("my-app", "secret reset", "root"));
        }

        @Test
        void refusesPublicClient() {
            when(clientRepository.findByClientId("my-app")).thenReturn(existingClient(null));

            assertThat(service.resetSecret("my-app", "root")).isEqualTo(new SecretResult(SecretStatus.PUBLIC_CLIENT, null));

            verify(clientRepository, never()).save(any());
        }

        @Test
        void reportsUnknownClient() {
            assertThat(service.resetSecret("nope", "root")).isEqualTo(new SecretResult(SecretStatus.NOT_FOUND, null));
        }
    }

    @Nested
    class SetDisabled {

        @Test
        void disablesAndEnablesKeepingTheRest() {
            RegisteredClient existing = existingClient("{enc}secret");
            when(clientRepository.findByClientId("my-app")).thenReturn(existing);

            assertThat(service.setDisabled("my-app", true, "root")).isTrue();

            RegisteredClient saved = savedClient();
            assertThat(SekankoClientSettings.isDisabled(saved.getClientSettings())).isTrue();
            assertThat(saved.getClientSecret()).isEqualTo("{enc}secret");
            assertThat(saved.getId()).isEqualTo(existing.getId());
            verify(eventPublisher).publishEvent(new OAuthClientChangedEvent("my-app", "disabled", "root"));
        }

        @Test
        void reportsUnknownClient() {
            assertThat(service.setDisabled("nope", true, "root")).isFalse();

            verify(clientRepository, never()).save(any());
        }
    }

    @Nested
    class ListClients {

        @Test
        void describesEveryClient() {
            when(clientQueries.findAll()).thenReturn(List.of(RegisteredClient.from(existingClient("{enc}secret"))
                    .clientSettings(SekankoClientSettings.newClient()
                            .setting(SekankoClientSettings.ACCOUNT_DELETION_NOTIFICATION_URI, "https://old.example.com/events").build())
                    .build()));

            assertThat(service.list()).containsExactly(
                    new AdminClientRow("my-app", "Stara nazwa", true, false, Set.of("openid"), null,
                            "https://old.example.com/events"));
        }
    }

    @Nested
    class Find {

        @Test
        void buildsTheEditFormFromTheClient() {
            RegisteredClient client = RegisteredClient.from(existingClient("{enc}secret"))
                    .scope("profile").scope("hub.read")
                    .postLogoutRedirectUri("https://old.example.com/")
                    .clientSettings(SekankoClientSettings.newClient().requireAuthorizationConsent(false)
                            .setting(SekankoClientSettings.REQUIRED_ROLE, "ROLE_ADMIN")
                            .setting(SekankoClientSettings.ACCOUNT_DELETION_NOTIFICATION_URI, "https://old.example.com/events").build())
                    .build();
            when(clientRepository.findByClientId("my-app")).thenReturn(client);

            assertThat(service.find("my-app")).contains(new AdminClientForm("my-app", "Stara nazwa", true,
                    "https://old.example.com/cb", "https://old.example.com/", "https://old.example.com/events", true, false, "hub.read", false, "ROLE_ADMIN", false));
        }

        @Test
        void isEmptyForUnknownClient() {
            assertThat(service.find("nope")).isEmpty();
        }
    }
}
