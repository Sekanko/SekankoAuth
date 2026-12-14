package sekankodev.pl.sekankoauth.user;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import sekankodev.pl.sekankoauth.security.SecurityConfig;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import sekankodev.pl.sekankoauth.role.Role;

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
    void passesMissingPasswordThroughAsNull() {
        // Spring Security 7 allows password-less UserDetails (passkeys, one-time tokens);
        // the form login then fails in the password encoder, not here
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user("johnny", null, "ROLE_USER")));

        assertThat(service.loadUserByUsername("johnny").getPassword()).isNull();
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

    private static final BCryptPasswordEncoder PASSWORD_ENCODER = new BCryptPasswordEncoder(4);

    /**
     * Through the provider the application uses for the login form, to check the actual outcome of a login.
     */
    private Authentication formLogin(String login, String rawPassword) {
        DaoAuthenticationProvider provider = new SecurityConfig().loginAuthenticationProvider(service, PASSWORD_ENCODER);
        return provider.authenticate(UsernamePasswordAuthenticationToken.unauthenticated(login, rawPassword));
    }

    private Authentication formLogin(SekankoUser user, String rawPassword) {
        when(userRepo.findByLogin(user.getLogin())).thenReturn(Optional.of(user));
        return formLogin(user.getLogin(), rawPassword);
    }

    @Test
    void enabledUserCanLogInWithCorrectPassword() {
        SekankoUser user = user("johnny", PASSWORD_ENCODER.encode("secret123"), "ROLE_USER");

        assertThat(formLogin(user, "secret123").isAuthenticated()).isTrue();
    }

    @Test
    void disabledUserCannotLogInEvenWithCorrectPassword() {
        SekankoUser user = user("johnny", PASSWORD_ENCODER.encode("secret123"), "ROLE_USER").setEnabled(false);

        assertThatThrownBy(() -> formLogin(user, "secret123")).isInstanceOf(DisabledException.class);
    }

    @Test
    void unknownLoginIsReportedAsBadCredentials() {
        when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> formLogin("ghost", "secret123")).isInstanceOf(BadCredentialsException.class);
    }

    @Test
    void wrongPasswordForDisabledUserIsReportedAsBadCredentials() {
        // otherwise "account inactive" on the login page reveals that the login exists, without knowing the password
        SekankoUser user = user("johnny", PASSWORD_ENCODER.encode("secret123"), "ROLE_USER").setEnabled(false);

        assertThatThrownBy(() -> formLogin(user, "wrong-password")).isInstanceOf(BadCredentialsException.class);
    }
}
