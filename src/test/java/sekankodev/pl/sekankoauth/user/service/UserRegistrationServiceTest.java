package sekankodev.pl.sekankoauth.user.service;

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
import sekankodev.pl.sekankoauth.user.dto.RegisterRequest;
import sekankodev.pl.sekankoauth.user.event.RegistrationOnTakenEmailEvent;
import sekankodev.pl.sekankoauth.user.event.UserRegisteredEvent;
import sekankodev.pl.sekankoauth.user.exception.UserAlreadyExistsException;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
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
    @Mock
    private ReservedLogins reservedLogins;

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

            service.register(new RegisterRequest("johnny", "secret123", "Johnny B", " John@Example.COM ", true));

            verify(userRepo).existsByLoginOrUsername("johnny", "Johnny B");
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
        void rejectsReservedLogin() {
            when(reservedLogins.isReserved("sekanko-hub")).thenReturn(true);

            assertThatThrownBy(() -> service.register(new RegisterRequest("sekanko-hub", "secret123", null, null, true)))
                    .isInstanceOf(UserAlreadyExistsException.class);

            verify(userRepo, never()).saveAndFlush(any());
        }

        @Test
        void neverStoresPlainPassword() {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", null, null, true));

            verify(passwordEncoder).encode("secret123");
            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getPassword()).isNotEqualTo("secret123");
        }

        @Test
        void publishesEventWhenEmailIsGiven() {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", null, "john@example.com", true));

            verify(eventPublisher).publishEvent(new UserRegisteredEvent(NEW_USER_ID));
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"   ", "\t\n"})
        void withoutEmailStoresNullAndPublishesNoEvent(String email) {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", null, email, true));

            verify(userRepo).existsByLoginOrUsername("johnny", "johnny");
            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getEmail()).isNull();
            verifyNoInteractions(eventPublisher);
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"   ", "\t"})
        void usesLoginAsUsernameWhenUsernameIsBlank(String username) {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", username, null, true));

            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getUsername()).isEqualTo("johnny");
        }

        @Test
        void stripsUsername() {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", "  Johnny B  ", null, true));

            verify(userRepo).existsByLoginOrUsername("johnny", "Johnny B");
            verify(userRepo).saveAndFlush(savedUser.capture());
            assertThat(savedUser.getValue().getUsername()).isEqualTo("Johnny B");
        }

        @Test
        void givesNewAccountAMutableRoleSet() {
            stubHappyPath();

            service.register(new RegisterRequest("johnny", "secret123", null, null, true));

            verify(userRepo).saveAndFlush(savedUser.capture());
            Role admin = new Role();
            assertThatNoException().isThrownBy(() -> savedUser.getValue().getRoles().add(admin));
        }

        @Test
        void rejectsTakenLoginOrUsername() {
            when(userRepo.existsByLoginOrUsername("johnny", "johnny")).thenReturn(true);

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "secret123", null, "john@example.com", true)))
                    .isInstanceOf(UserAlreadyExistsException.class)
                    .hasMessage("Login, username or email is already in use")
                    .hasNoCause();

            verify(userRepo, never()).saveAndFlush(any());
            verifyNoInteractions(passwordEncoder, roleService, eventPublisher);
        }

        @Test
        void takenVerifiedEmailLooksLikeSuccessButCreatesNothingAndWarnsTheOwner() {
            SekankoUser owner = new SekankoUser().setLogin("owner").setUsername("Owner").setEmail("john@example.com");
            when(userRepo.findByEmailAndEmailVerifiedTrue("john@example.com")).thenReturn(java.util.Optional.of(owner));
            stubEncoder();

            assertThatNoException().isThrownBy(
                    () -> service.register(new RegisterRequest("johnny", "secret123", null, "john@example.com", true)));

            verify(userRepo, never()).saveAndFlush(any());
            verify(passwordEncoder).encode("secret123");
            verify(eventPublisher).publishEvent(new RegistrationOnTakenEmailEvent("john@example.com", owner.getDisplayName()));
            verifyNoInteractions(roleService);
        }

        @Test
        void takenLoginIsStillRejectedWhenTheEmailIsTakenToo() {
            when(userRepo.existsByLoginOrUsername("johnny", "johnny")).thenReturn(true);

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "secret123", null, "john@example.com", true)))
                    .isInstanceOf(UserAlreadyExistsException.class);

            verify(userRepo, never()).findByEmailAndEmailVerifiedTrue(anyString());
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void translatesConstraintViolationFromConcurrentRegistration() {
            when(roleService.getBaseRole()).thenReturn(baseRole);
            stubEncoder();
            DataIntegrityViolationException duplicate = new DataIntegrityViolationException("uk_sekanko_users_login");
            when(userRepo.saveAndFlush(any(SekankoUser.class))).thenThrow(duplicate);

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "secret123", null, "john@example.com", true)))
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

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "secret123", null, "john@example.com", true)))
                    .isSameAs(timeout);

            verifyNoInteractions(eventPublisher);
        }

        @Test
        void propagatesMissingBaseRole() {
            stubEncoder();
            when(roleService.getBaseRole()).thenThrow(new RoleNotFoundException("ROLE_USER"));

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "secret123", null, null, true)))
                    .isInstanceOf(RoleNotFoundException.class)
                    .hasMessage("Role with name ROLE_USER not found");

            verify(userRepo, never()).saveAndFlush(any());
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void propagatesPasswordEncoderRejection() {
            // BCryptPasswordEncoder throws for passwords over 72 bytes
            when(passwordEncoder.encode(anyString())).thenThrow(new IllegalArgumentException("password cannot be more than 72 bytes"));

            assertThatThrownBy(() -> service.register(new RegisterRequest("johnny", "x".repeat(73), null, null, true)))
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
}
