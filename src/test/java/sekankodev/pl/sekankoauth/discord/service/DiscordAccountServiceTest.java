package sekankodev.pl.sekankoauth.discord.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import sekankodev.pl.sekankoauth.discord.event.DiscordLinkedEvent;
import sekankodev.pl.sekankoauth.discord.event.DiscordUnlinkedEvent;
import sekankodev.pl.sekankoauth.discord.exception.DiscordEmailAlreadyInUseException;
import sekankodev.pl.sekankoauth.discord.model.DiscordProfile;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.role.RoleNotFoundException;
import sekankodev.pl.sekankoauth.role.RoleService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Scenarios moved from {@code UserRegistrationServiceTest} together with {@code findOrRegisterDiscordUser}.
 */
@ExtendWith(MockitoExtension.class)
class DiscordAccountServiceTest {
    private static final UUID NEW_USER_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");

    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private RoleService roleService;
    @Mock
    private DiscordProfileSync discordProfileSync;
    @Mock
    private ApplicationEventPublisher eventPublisher;
    /**
     * Not a dependency of the service; kept so the moved scenarios still state that a Discord login
     * does not hash a password.
     */
    @Mock
    private PasswordEncoder passwordEncoder;

    @InjectMocks
    private DiscordAccountService service;

    @Captor
    private ArgumentCaptor<SekankoUser> savedUser;

    private Role baseRole;

    @BeforeEach
    void setUp() {
        baseRole = new Role();
        baseRole.setName("ROLE_USER");
    }

    /**
     * Simulates the database: assigns an id and returns the same instance.
     */
    private void stubSaveAssigningId() {
        when(userRepo.saveAndFlush(any(SekankoUser.class))).thenAnswer(invocation -> {
            SekankoUser user = invocation.getArgument(0);
            return user.setId(NEW_USER_ID);
        });
    }

    @Nested
    class FindOrRegisterDiscordUser {
        private final DiscordProfile profile =
                new DiscordProfile("123456", "neo", "Neo The One", " Neo@Example.COM ", "a1b2c3");

        private void stubNewUser() {
            when(userRepo.findByDiscordId("123456")).thenReturn(Optional.empty());
            when(roleService.getBaseRole()).thenReturn(baseRole);
            stubSaveAssigningId();
        }

        @Test
        void returnsExistingAccountRefreshedWithDiscordData() {
            SekankoUser existing = new SekankoUser().setDiscordId("123456").setLogin("discord_123456");
            when(userRepo.findByDiscordId("123456")).thenReturn(Optional.of(existing));

            assertThat(service.findOrRegisterDiscordUser(profile)).isSameAs(existing);

            verify(discordProfileSync).apply(existing, profile);
            verify(userRepo, never()).saveAndFlush(any());
            verify(userRepo, never()).existsByEmailAndEmailVerifiedTrue(any());
            verifyNoInteractions(passwordEncoder, roleService, eventPublisher);
        }

        @Test
        void createsAccountOnFirstLogin() {
            stubNewUser();

            SekankoUser result = service.findOrRegisterDiscordUser(profile);

            verify(userRepo).saveAndFlush(savedUser.capture());
            SekankoUser user = savedUser.getValue();
            assertThat(result).isSameAs(user);
            assertThat(user.getId()).isEqualTo(NEW_USER_ID);
            assertThat(user.getDiscordId()).isEqualTo("123456");
            assertThat(user.getLogin()).isEqualTo("discord_123456");
            assertThat(user.getUsername()).isEqualTo("neo");
            assertThat(user.getNickname()).isEqualTo("Neo The One");
            assertThat(user.getDisplayName()).isEqualTo("Neo The One");
            assertThat(user.getDiscordAvatarHash()).isEqualTo("a1b2c3");
            assertThat(user.getEmail()).isEqualTo("neo@example.com");
            assertThat(user.isEmailVerified()).isTrue();
            assertThat(user.isEnabled()).isTrue();
            assertThat(user.getRoles()).containsExactly(baseRole);
            verifyNoInteractions(discordProfileSync);
        }

        @Test
        void createsAccountWithoutPassword() {
            // no password marks an account without local login: the login form treats it as unknown
            stubNewUser();

            service.findOrRegisterDiscordUser(profile);

            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getPassword()).isNull();
            assertThat(savedUser.getValue().hasLocalPassword()).isFalse();
            verifyNoInteractions(passwordEncoder);
        }

        @Test
        void checksNormalizedEmailForConflicts() {
            stubNewUser();

            service.findOrRegisterDiscordUser(profile);

            verify(userRepo).existsByEmailAndEmailVerifiedTrue("neo@example.com");
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"  "})
        void createsUnverifiedAccountWithoutEmail(String email) {
            stubNewUser();
            DiscordProfile noEmail = new DiscordProfile("123456", "neo", "Neo", email, null);

            service.findOrRegisterDiscordUser(noEmail);

            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getEmail()).isNull();
            assertThat(savedUser.getValue().isEmailVerified()).isFalse();
            assertThat(savedUser.getValue().getDiscordAvatarHash()).isNull();
            verify(userRepo, never()).existsByEmailAndEmailVerifiedTrue(any());
        }

        @Test
        void rejectsEmailUsedByAnotherAccount() {
            when(userRepo.findByDiscordId("123456")).thenReturn(Optional.empty());
            when(userRepo.existsByEmailAndEmailVerifiedTrue("neo@example.com")).thenReturn(true);

            assertThatThrownBy(() -> service.findOrRegisterDiscordUser(profile))
                    .isInstanceOf(DiscordEmailAlreadyInUseException.class)
                    .hasMessage("Email from Discord account is already used by another account");

            verify(userRepo, never()).saveAndFlush(any());
            verifyNoInteractions(passwordEncoder, roleService);
        }

        @Test
        void suffixesTakenUsernameWithDiscordId() {
            stubNewUser();
            when(userRepo.existsByUsername("neo")).thenReturn(true);

            service.findOrRegisterDiscordUser(profile);

            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getUsername()).isEqualTo("neo_123456");
        }

        @Test
        void usesUsernameAsDisplayNameWithoutGlobalName() {
            stubNewUser();

            service.findOrRegisterDiscordUser(new DiscordProfile("123456", "neo", null, null, null));

            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getNickname()).isNull();
            assertThat(savedUser.getValue().getDisplayName()).isEqualTo("neo");
        }

        @Test
        void doesNotPublishVerificationEvent() {
            stubNewUser();

            service.findOrRegisterDiscordUser(profile);

            verifyNoInteractions(eventPublisher);
        }

        @Test
        void propagatesConstraintViolationUnchanged() {
            // DiscordOAuth2Service maps it to an OAuth2 error, so it must not be wrapped here
            when(userRepo.findByDiscordId("123456")).thenReturn(Optional.empty());
            when(roleService.getBaseRole()).thenReturn(baseRole);
            DataIntegrityViolationException duplicate = new DataIntegrityViolationException("uk_sekanko_users_discord_id");
            when(userRepo.saveAndFlush(any(SekankoUser.class))).thenThrow(duplicate);

            assertThatThrownBy(() -> service.findOrRegisterDiscordUser(profile)).isSameAs(duplicate);
        }

        @Test
        void propagatesMissingBaseRole() {
            when(userRepo.findByDiscordId("123456")).thenReturn(Optional.empty());
            when(roleService.getBaseRole()).thenThrow(new RoleNotFoundException("ROLE_USER"));

            assertThatThrownBy(() -> service.findOrRegisterDiscordUser(profile))
                    .isInstanceOf(RoleNotFoundException.class);

            verify(userRepo, never()).saveAndFlush(any());
        }

        @Test
        void throwsOnNullProfile() {
            assertThatNullPointerException().isThrownBy(() -> service.findOrRegisterDiscordUser(null));

            verifyNoInteractions(userRepo);
        }
    }

    @Nested
    class Link {
        private final DiscordProfile profile = new DiscordProfile("123456", "neo", "Neo", null, null);

        private SekankoUser localUser() {
            return new SekankoUser().setLogin("johnny").setUsername("johnny").setPassword("hash")
                    .setEmail("j@x.pl").setEmailVerified(true);
        }

        @Test
        void linksAndPublishesEventWithVerifiedEmail() {
            SekankoUser user = localUser();
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            when(userRepo.findByDiscordId("123456")).thenReturn(Optional.empty());

            DiscordAccountService.LinkResult result = service.link("johnny", profile);

            assertThat(result.status()).isEqualTo(DiscordAccountService.LinkStatus.LINKED);
            assertThat(user.getDiscordId()).isEqualTo("123456");
            verify(eventPublisher).publishEvent(new DiscordLinkedEvent("johnny", "j@x.pl", "johnny"));
        }

        @Test
        void refreshingAlreadyLinkedAccountPublishesNoEvent() {
            SekankoUser user = localUser().setDiscordId("123456");
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));

            service.link("johnny", profile);

            verifyNoInteractions(eventPublisher);
        }

        @Test
        void discordAccountOfAnotherUserIsRefusedWithoutEvent() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(localUser()));
            when(userRepo.findByDiscordId("123456")).thenReturn(Optional.of(new SekankoUser()));

            assertThat(service.link("johnny", profile).status()).isEqualTo(DiscordAccountService.LinkStatus.DISCORD_IN_USE);

            verifyNoInteractions(eventPublisher);
        }
    }

    @Nested
    class Unlink {

        @Test
        void unlinksAndPublishesEvent() {
            SekankoUser user = new SekankoUser().setLogin("johnny").setUsername("johnny").setPassword("hash")
                    .setDiscordId("123456").setNickname("Neo").setEmail("j@x.pl").setEmailVerified(true);
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));

            assertThat(service.unlink("johnny")).isTrue();

            assertThat(user.getDiscordId()).isNull();
            verify(eventPublisher).publishEvent(new DiscordUnlinkedEvent("johnny", "j@x.pl", "johnny"));
        }

        @Test
        void accountWithoutPasswordCannotUnlinkAndPublishesNothing() {
            SekankoUser user = new SekankoUser().setLogin("discord_1").setDiscordId("1");
            when(userRepo.findByLogin("discord_1")).thenReturn(Optional.of(user));

            assertThat(service.unlink("discord_1")).isFalse();

            verifyNoInteractions(eventPublisher);
        }
    }
}
