package sekankodev.pl.sekankoauth.gdpr;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import sekankodev.pl.sekankoauth.audit.model.SecurityEvent;
import sekankodev.pl.sekankoauth.audit.service.SecurityEventService;
import sekankodev.pl.sekankoauth.audit.model.SecurityEventType;
import sekankodev.pl.sekankoauth.authserver.model.ClientAccess;
import sekankodev.pl.sekankoauth.authserver.repository.ClientAccessQueries;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.event.PersonalDataExportedEvent;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PersonalDataExportServiceTest {
    private static final UUID USER_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final Instant CREATED = Instant.parse("2026-01-01T10:00:00Z");

    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private ClientAccessQueries clientAccessQueries;
    @Mock
    private SecurityEventService securityEventService;
    @Mock
    private PasskeyService passkeyService;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @InjectMocks
    private PersonalDataExportService service;

    private static SekankoUser user() {
        Role role = new Role();
        role.setName("ROLE_USER");
        SekankoUser user = new SekankoUser()
                .setId(USER_ID)
                .setLogin("johnny")
                .setUsername("johnny_b")
                .setPassword("SECRET-HASH")
                .setEmail("john@example.com")
                .setEmailVerified(true)
                .setDiscordId("123")
                .setNickname("Johnny")
                .setCreatedAt(CREATED)
                .acceptTerms("2026-12-15", CREATED);
        user.getRoles().add(role);
        return user;
    }

    @Nested
    class Export {

        @Test
        void collectsAccountRolesClientsAndEvents() {
            ClientAccess access = new ClientAccess("hub", "Sekanko Hub", Set.of("openid"), List.of());
            SecurityEvent event = new SecurityEvent()
                    .setType(SecurityEventType.LOGIN_SUCCESS)
                    .setCreatedAt(CREATED)
                    .setIp("10.0.0.1")
                    .setUserAgent("Firefox")
                    .setDetails("details")
                    .setActor("admin-secret");
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));
            when(clientAccessQueries.findByPrincipal("johnny")).thenReturn(List.of(access));
            when(securityEventService.findForUser(USER_ID, PersonalDataExportService.MAX_EVENTS)).thenReturn(List.of(event));

            PersonalDataExport export = service.export("johnny").orElseThrow();

            assertThat(export.account().id()).isEqualTo(USER_ID);
            assertThat(export.account().login()).isEqualTo("johnny");
            assertThat(export.account().email()).isEqualTo("john@example.com");
            assertThat(export.account().emailVerified()).isTrue();
            assertThat(export.account().discordId()).isEqualTo("123");
            assertThat(export.account().termsVersion()).isEqualTo("2026-12-15");
            assertThat(export.account().createdAt()).isEqualTo(CREATED);
            assertThat(export.roles()).containsExactly("ROLE_USER");
            assertThat(export.clientApplications()).containsExactly(access);
            assertThat(export.securityEvents()).containsExactly(
                    new PersonalDataExport.SecurityEventEntry("LOGIN_SUCCESS", CREATED, "10.0.0.1", "Firefox", "details"));
            assertThat(export.exportedAt()).isNotNull();
        }

        @Test
        void containsPasskeysWithLabelDatesAndCredentialId() {
            Instant lastUsed = Instant.parse("2026-12-01T10:00:00Z");
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));
            when(passkeyService.list("johnny")).thenReturn(List.of(new PasskeyService.Passkey("cred-1", "Telefon", CREATED, lastUsed)));

            PersonalDataExport export = service.export("johnny").orElseThrow();

            assertThat(export.passkeys()).containsExactly(new PersonalDataExport.Passkey("cred-1", "Telefon", CREATED, lastUsed));
        }

        @Test
        void leavesOutIpAndUserAgentOfFailedLogins() {
            SecurityEvent failure = new SecurityEvent()
                    .setType(SecurityEventType.LOGIN_FAILURE)
                    .setCreatedAt(CREATED)
                    .setIp("203.0.113.9")
                    .setUserAgent("Attacker/1.0")
                    .setDetails("BadCredentialsException");
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));
            when(securityEventService.findForUser(USER_ID, PersonalDataExportService.MAX_EVENTS)).thenReturn(List.of(failure));

            PersonalDataExport export = service.export("johnny").orElseThrow();

            assertThat(export.securityEvents()).containsExactly(
                    new PersonalDataExport.SecurityEventEntry("LOGIN_FAILURE", CREATED, null, null, "BadCredentialsException"));
        }

        @Test
        void neverContainsTheActorOfAnEvent() {
            SecurityEvent blocked = new SecurityEvent()
                    .setType(SecurityEventType.ACCOUNT_BLOCKED)
                    .setCreatedAt(CREATED)
                    .setActor("admin-secret");
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));
            when(securityEventService.findForUser(USER_ID, PersonalDataExportService.MAX_EVENTS)).thenReturn(List.of(blocked));

            assertThat(service.export("johnny").orElseThrow().toString()).doesNotContain("admin-secret");
        }

        @Test
        void neverContainsThePasswordHash() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));

            PersonalDataExport export = service.export("johnny").orElseThrow();

            assertThat(export.toString()).doesNotContain("SECRET-HASH");
        }

        @Test
        void publishesTheDownload() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));

            service.export("johnny");

            verify(eventPublisher).publishEvent(new PersonalDataExportedEvent("johnny"));
        }

        @Test
        void isEmptyAndPublishesNothingForUnknownLogin() {
            when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

            assertThat(service.export("ghost")).isEmpty();

            verify(eventPublisher, never()).publishEvent(any(Object.class));
            verify(securityEventService, never()).findForUser(any(), anyInt());
        }
    }
}
