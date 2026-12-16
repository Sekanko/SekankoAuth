package sekankodev.pl.sekankoauth.admin.config;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService.RoleResult;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.Optional;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Single-method class: tests are flat.
 */
@ExtendWith(MockitoExtension.class)
class AdminBootstrapTest {
    private static final UUID USER_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");

    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private AdminRoleService adminRoleService;

    @InjectMocks
    private AdminBootstrap bootstrap;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(bootstrap, "adminRole", "ROLE_ADMIN");
    }

    private void run(String login, String email) {
        ReflectionTestUtils.setField(bootstrap, "adminLogin", login);
        ReflectionTestUtils.setField(bootstrap, "adminEmail", email);
        bootstrap.run(new DefaultApplicationArguments());
    }

    private static SekankoUser account(boolean emailVerified) {
        return new SekankoUser().setId(USER_ID).setLogin("johnny").setEmail("Johnny@Example.com").setEmailVerified(emailVerified);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  "})
    void doesNothingWithoutConfiguration(String blank) {
        run(blank, blank);

        verifyNoInteractions(userRepo, adminRoleService);
    }

    @Test
    void doesNothingWhenOnlyTheLoginIsConfigured() {
        run("johnny", "");

        verifyNoInteractions(userRepo, adminRoleService);
    }

    @Test
    void doesNothingWhenOnlyTheEmailIsConfigured() {
        run("", "johnny@example.com");

        verifyNoInteractions(userRepo, adminRoleService);
    }

    @Test
    void grantsAdminRoleToTheAccountWithTheVerifiedEmailIgnoringCase() {
        when(userRepo.existsByRoles_Name("ROLE_ADMIN")).thenReturn(false);
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(account(true)));
        when(adminRoleService.grant(USER_ID, "ROLE_ADMIN", "bootstrap")).thenReturn(RoleResult.CHANGED);

        run(" johnny ", " johnny@example.COM ");

        verify(adminRoleService).grant(USER_ID, "ROLE_ADMIN", "bootstrap");
    }

    @Test
    void refusesWhenTheEmailIsNotVerified() {
        when(userRepo.existsByRoles_Name("ROLE_ADMIN")).thenReturn(false);
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(account(false)));

        run("johnny", "johnny@example.com");

        verifyNoInteractions(adminRoleService);
    }

    @Test
    void refusesWhenTheEmailDiffers() {
        when(userRepo.existsByRoles_Name("ROLE_ADMIN")).thenReturn(false);
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(account(true)));

        run("johnny", "someone-else@example.com");

        verifyNoInteractions(adminRoleService);
    }

    @Test
    void doesNothingWhenAnAdministratorAlreadyExists() {
        when(userRepo.existsByRoles_Name("ROLE_ADMIN")).thenReturn(true);

        run("johnny", "johnny@example.com");

        verifyNoInteractions(adminRoleService);
        verify(userRepo, never()).findByLogin(any());
    }

    @Test
    void doesNotFailWhenTheAccountDoesNotExist() {
        when(userRepo.existsByRoles_Name("ROLE_ADMIN")).thenReturn(false);
        when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

        run("ghost", "ghost@example.com");

        verifyNoInteractions(adminRoleService);
    }
}
