package sekankodev.pl.sekankoauth.user;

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
import org.springframework.dao.QueryTimeoutException;
import org.springframework.security.crypto.password.PasswordEncoder;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.role.RoleNotFoundException;
import sekankodev.pl.sekankoauth.role.RoleService;
import sekankodev.pl.sekankoauth.user.dto.DiscordProfile;
import sekankodev.pl.sekankoauth.user.dto.RegisterRequest;
import sekankodev.pl.sekankoauth.user.event.UserRegisteredEvent;
import sekankodev.pl.sekankoauth.user.exception.DiscordEmailAlreadyInUseException;
import sekankodev.pl.sekankoauth.user.exception.UserAlreadyExistsException;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserRegistrationServiceTest {
    private static final UUID NEW_USER_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");

    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private RoleService roleService;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @InjectMocks
    private UserRegistrationService service;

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

    private void stubEncoder() {
        when(passwordEncoder.encode(anyString())).thenAnswer(invocation -> "ENC(" + invocation.getArgument(0) + ")");
    }

    @Nested
    class Register {

        private void stubHappyPath() {
            when(roleService.getBaseRole()).thenReturn(baseRole);
            stubEncoder();
            stubSaveAssigningId();
        }

        @Test
        void createsLocalAccount() {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", "Johnny B", " John@Example.COM "));

            verify(userRepo).existsByLoginOrUsernameOrEmail("johnny", "Johnny B", "john@example.com");
            verify(userRepo).saveAndFlush(savedUser.capture());
            SekankoUser user = savedUser.getValue();
            assertThat(user.getLogin()).isEqualTo("johnny");
            assertThat(user.getUsername()).isEqualTo("Johnny B");
            assertThat(user.getEmail()).isEqualTo("john@example.com");
            assertThat(user.isEmailVerified()).isFalse();
            assertThat(user.getPassword()).isEqualTo("ENC(secret123)");
            assertThat(user.isEnabled()).isTrue();
            assertThat(user.getRoles()).containsExactly(baseRole);
            assertThat(user.getDiscordId()).isNull();
        }

        @Test
        void neverStoresPlainPassword() {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", null, null));

            verify(passwordEncoder).encode("secret123");
            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getPassword()).isNotEqualTo("secret123");
        }

        @Test
        void publishesEventWhenEmailIsGiven() {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", null, "john@example.com"));

            verify(eventPublisher).publishEvent(new UserRegisteredEvent(NEW_USER_ID));
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"   ", "\t\n"})
        void withoutEmailStoresNullAndPublishesNoEvent(String email) {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", null, email));

            verify(userRepo).existsByLoginOrUsernameOrEmail("johnny", "johnny", null);
            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getEmail()).isNull();
            verifyNoInteractions(eventPublisher);
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"   ", "\t"})
        void usesLoginAsUsernameWhenUsernameIsBlank(String username) {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", username, null));

            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getUsername()).isEqualTo("johnny");
        }

        @Test
        void stripsUsername() {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", "  Johnny B  ", null));

            verify(userRepo).existsByLoginOrUsernameOrEmail("johnny", "Johnny B", null);
            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getUsername()).isEqualTo("Johnny B");
        }

        @Test
        void givesNewAccountAMutableRoleSet() {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", null, null));

            verify(userRepo).saveAndFlush(savedUser.capture());
            Role admin = new Role();
            assertThatNoException().isThrownBy(() -> savedUser.getValue().getRoles().add(admin));
        }

        @Test
        void rejectsTakenLoginUsernameOrEmail() {
            when(userRepo.existsByLoginOrUsernameOrEmail("johnny", "johnny", "john@example.com")).thenReturn(true);

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "secret123", null, "john@example.com")))
                    .isInstanceOf(UserAlreadyExistsException.class)
                    .hasMessage("Login, username or email is already in use")
                    .hasNoCause();

            verify(userRepo, never()).saveAndFlush(any());
            verifyNoInteractions(passwordEncoder, roleService, eventPublisher);
        }

        @Test
        void translatesConstraintViolationFromConcurrentRegistration() {
            when(roleService.getBaseRole()).thenReturn(baseRole);
            stubEncoder();
            DataIntegrityViolationException duplicate = new DataIntegrityViolationException("uk_sekanko_users_login");
            when(userRepo.saveAndFlush(any(SekankoUser.class))).thenThrow(duplicate);

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "secret123", null, "john@example.com")))
                    .isInstanceOf(UserAlreadyExistsException.class)
                    .hasMessage("Login, username or email is already in use")
                    .hasCause(duplicate);

            verifyNoInteractions(eventPublisher);
        }

        @Test
        void propagatesOtherDatabaseErrorsUnchanged() {
            when(roleService.getBaseRole()).thenReturn(baseRole);
            stubEncoder();
            QueryTimeoutException timeout = new QueryTimeoutException("timeout");
            when(userRepo.saveAndFlush(any(SekankoUser.class))).thenThrow(timeout);

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "secret123", null, "john@example.com")))
                    .isSameAs(timeout);

            verifyNoInteractions(eventPublisher);
        }

        @Test
        void propagatesMissingBaseRole() {
            stubEncoder();
            when(roleService.getBaseRole()).thenThrow(new RoleNotFoundException("ROLE_USER"));

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "secret123", null, null)))
                    .isInstanceOf(RoleNotFoundException.class)
                    .hasMessage("Role with name ROLE_USER not found");

            verify(userRepo, never()).saveAndFlush(any());
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void propagatesPasswordEncoderRejection() {
            // BCryptPasswordEncoder throws for passwords over 72 bytes
            when(passwordEncoder.encode(anyString())).thenThrow(new IllegalArgumentException("password cannot be more than 72 bytes"));

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "x".repeat(73), null, null)))
                    .isInstanceOf(IllegalArgumentException.class);

            verify(userRepo, never()).saveAndFlush(any());
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void throwsOnNullRequest() {
            assertThatNullPointerException().isThrownBy(() -> service.register(null));

            verifyNoInteractions(userRepo, passwordEncoder, roleService, eventPublisher);
        }
    }

    @Nested
    class FindOrRegisterDiscordUser {
        private final DiscordProfile profile =
                new DiscordProfile("123456", "neo", "Neo The One", " Neo@Example.COM ", "a1b2c3");

        private void stubNewUser() {
            when(userRepo.findByDiscordId("123456")).thenReturn(Optional.empty());
            when(roleService.getBaseRole()).thenReturn(baseRole);
            stubEncoder();
            stubSaveAssigningId();
        }

        @Test
        void returnsExistingAccountWithoutChanges() {
            SekankoUser existing = new SekankoUser().setDiscordId("123456").setLogin("discord_123456");
            when(userRepo.findByDiscordId("123456")).thenReturn(Optional.of(existing));

            assertThat(service.findOrRegisterDiscordUser(profile)).isSameAs(existing);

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
            assertThat(user.getAvatarUrl()).isEqualTo("a1b2c3");
            assertThat(user.getEmail()).isEqualTo("neo@example.com");
            assertThat(user.isEmailVerified()).isTrue();
            assertThat(user.isEnabled()).isTrue();
            assertThat(user.getRoles()).containsExactly(baseRole);
        }

        @Test
        void setsRandomUnusablePassword() {
            stubNewUser();
            ArgumentCaptor<String> rawPassword = ArgumentCaptor.forClass(String.class);

            service.findOrRegisterDiscordUser(profile);
            service.findOrRegisterDiscordUser(profile);

            verify(passwordEncoder, times(2)).encode(rawPassword.capture());
            assertThat(rawPassword.getAllValues())
                    .allSatisfy(password -> assertThat(UUID.fromString(password)).isNotNull())
                    .doesNotHaveDuplicates();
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
            assertThat(savedUser.getValue().getAvatarUrl()).isNull();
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
            stubEncoder();
            DataIntegrityViolationException duplicate = new DataIntegrityViolationException("uk_sekanko_users_discord_id");
            when(userRepo.saveAndFlush(any(SekankoUser.class))).thenThrow(duplicate);

            assertThatThrownBy(() -> service.findOrRegisterDiscordUser(profile)).isSameAs(duplicate);
        }

        @Test
        void propagatesMissingBaseRole() {
            when(userRepo.findByDiscordId("123456")).thenReturn(Optional.empty());
            stubEncoder();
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
}
