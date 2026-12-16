package sekankodev.pl.sekankoauth.user.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SekankoUserDetailsServiceTest {

    @Mock
    private SekankoUserRepository userRepo;

    @InjectMocks
    private SekankoUserDetailsService service;

    private static SekankoUser user(String login, String passwordHash, String... roleNames) {
        SekankoUser user = new SekankoUser()
                .setId(UUID.randomUUID())
                .setLogin(login)
                .setUsername(login)
                .setPassword(passwordHash);
        for (String name : roleNames) {
            Role role = new Role();
            role.setName(name);
            user.getRoles().add(role);
        }
        return user;
    }

    @Test
    void loadsUserWithLoginPasswordAndRoles() {
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user("johnny", "{bcrypt}hash", "ROLE_USER", "ROLE_ADMIN")));

        UserDetails details = service.loadUserByUsername("johnny");

        assertThat(details.getUsername()).isEqualTo("johnny");
        assertThat(details.getPassword()).isEqualTo("{bcrypt}hash");
        assertThat(details.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
        assertThat(details.isAccountNonExpired()).isTrue();
        assertThat(details.isAccountNonLocked()).isTrue();
        assertThat(details.isCredentialsNonExpired()).isTrue();
    }

    @Test
    void loadsUserWithoutRoles() {
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user("johnny", "hash")));

        assertThat(service.loadUserByUsername("johnny").getAuthorities()).isEmpty();
    }

    @Test
    void throwsWhenUserDoesNotExist() {
        when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.loadUserByUsername("ghost"))
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessage("User not found: ghost");
    }

    @Test
    void throwsUsernameNotFoundForEmptyLogin() {
        when(userRepo.findByLogin("")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.loadUserByUsername(""))
                .isInstanceOf(UsernameNotFoundException.class);
    }

    @Test
    void treatsAccountWithoutPasswordAsNotFound() {
        // accounts created by a Discord login have no password; the form answers "bad credentials" like for an unknown login
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user("johnny", null, "ROLE_USER")));

        assertThatThrownBy(() -> service.loadUserByUsername("johnny"))
                .isInstanceOf(UsernameNotFoundException.class);
    }

    @Test
    void rejectsUserWithEmptyLogin() {
        // the only argument check left in Spring Security's User constructor
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user("", "hash", "ROLE_USER")));

        assertThatIllegalArgumentException().isThrownBy(() -> service.loadUserByUsername("johnny"));
    }

    @Test
    void propagatesRepositoryFailure() {
        DataAccessResourceFailureException dbDown = new DataAccessResourceFailureException("db down");
        when(userRepo.findByLogin("johnny")).thenThrow(dbDown);

        assertThatThrownBy(() -> service.loadUserByUsername("johnny")).isSameAs(dbDown);
    }

    @Test
    void enabledUserIsEnabled() {
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user("johnny", "hash", "ROLE_USER")));

        assertThat(service.loadUserByUsername("johnny").isEnabled()).isTrue();
    }

    @Test
    void disabledUserIsNotEnabled() {
        // DaoAuthenticationProvider then rejects the login with DisabledException
        SekankoUser disabled = user("johnny", "hash", "ROLE_USER").setEnabled(false);
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(disabled));

        assertThat(service.loadUserByUsername("johnny").isEnabled()).isFalse();
    }
}
