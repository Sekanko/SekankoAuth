package sekankodev.pl.sekankoauth.admin.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService.RoleOption;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService.RoleResult;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.role.RoleGrantedEvent;
import sekankodev.pl.sekankoauth.role.RoleRepository;
import sekankodev.pl.sekankoauth.role.RoleRevokedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AdminRoleServiceTest {
    private static final UUID USER_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final Role USER_ROLE = role("ROLE_USER");
    private static final Role ADMIN_ROLE = role("ROLE_ADMIN");
    private static final Role EDITOR_ROLE = role("ROLE_EDITOR");

    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private RoleRepository roleRepo;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @InjectMocks
    private AdminRoleService service;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(service, "baseRole", "ROLE_USER");
        ReflectionTestUtils.setField(service, "adminRole", "ROLE_ADMIN");
    }

    private static Role role(String name) {
        Role role = new Role();
        role.setName(name);
        return role;
    }

    private SekankoUser user(Role... roles) {
        SekankoUser user = new SekankoUser().setId(USER_ID).setLogin("johnny").setUsername("Johnny");
        user.setRoles(new HashSet<>(Set.of(roles)));
        return user;
    }

    @Nested
    class Grant {

        @Test
        void addsRoleAndPublishesEvent() {
            SekankoUser user = user(USER_ROLE);
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));
            when(roleRepo.findByName("ROLE_EDITOR")).thenReturn(Optional.of(EDITOR_ROLE));

            assertThat(service.grant(USER_ID, "ROLE_EDITOR", "root")).isEqualTo(RoleResult.CHANGED);

            assertThat(user.getRoles()).contains(EDITOR_ROLE);
            verify(eventPublisher).publishEvent(new RoleGrantedEvent("johnny", "ROLE_EDITOR", "root"));
        }

        @Test
        void changesNothingWhenAccountHasTheRole() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(USER_ROLE, EDITOR_ROLE)));
            when(roleRepo.findByName("ROLE_EDITOR")).thenReturn(Optional.of(EDITOR_ROLE));

            assertThat(service.grant(USER_ID, "ROLE_EDITOR", "root")).isEqualTo(RoleResult.UNCHANGED);

            verifyNoInteractions(eventPublisher);
        }

        @Test
        void reportsUnknownUser() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.empty());

            assertThat(service.grant(USER_ID, "ROLE_EDITOR", "root")).isEqualTo(RoleResult.USER_NOT_FOUND);
        }

        @Test
        void reportsUnknownRole() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(USER_ROLE)));
            when(roleRepo.findByName("ROLE_NOPE")).thenReturn(Optional.empty());

            assertThat(service.grant(USER_ID, "ROLE_NOPE", "root")).isEqualTo(RoleResult.ROLE_NOT_FOUND);

            verifyNoInteractions(eventPublisher);
        }
    }

    @Nested
    class Revoke {

        @Test
        void removesRoleAndPublishesEvent() {
            SekankoUser user = user(USER_ROLE, EDITOR_ROLE);
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));
            when(roleRepo.findByName("ROLE_EDITOR")).thenReturn(Optional.of(EDITOR_ROLE));

            assertThat(service.revoke(USER_ID, "ROLE_EDITOR", "root")).isEqualTo(RoleResult.CHANGED);

            assertThat(user.getRoles()).containsExactly(USER_ROLE);
            verify(eventPublisher).publishEvent(new RoleRevokedEvent("johnny", "ROLE_EDITOR", "root"));
        }

        @Test
        void refusesToRevokeAdminRoleFromAnotherAdministrator() {
            SekankoUser user = user(USER_ROLE, ADMIN_ROLE);
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));
            when(roleRepo.findByName("ROLE_ADMIN")).thenReturn(Optional.of(ADMIN_ROLE));

            assertThat(service.revoke(USER_ID, "ROLE_ADMIN", "root")).isEqualTo(RoleResult.OTHER_ADMIN_ROLE);

            assertThat(user.getRoles()).contains(ADMIN_ROLE);
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void revokingAdminRoleFromAnAccountWithoutItIsUnchanged() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(USER_ROLE)));
            when(roleRepo.findByName("ROLE_ADMIN")).thenReturn(Optional.of(ADMIN_ROLE));

            assertThat(service.revoke(USER_ID, "ROLE_ADMIN", "root")).isEqualTo(RoleResult.UNCHANGED);
        }

        @Test
        void refusesToRevokeAdminRoleFromYourself() {
            SekankoUser user = user(USER_ROLE, ADMIN_ROLE);
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));
            when(roleRepo.findByName("ROLE_ADMIN")).thenReturn(Optional.of(ADMIN_ROLE));

            assertThat(service.revoke(USER_ID, "ROLE_ADMIN", "JOHNNY")).isEqualTo(RoleResult.OWN_ADMIN_ROLE);

            assertThat(user.getRoles()).contains(ADMIN_ROLE);
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void refusesToRevokeBaseRole() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(USER_ROLE)));
            when(roleRepo.findByName("ROLE_USER")).thenReturn(Optional.of(USER_ROLE));

            assertThat(service.revoke(USER_ID, "ROLE_USER", "root")).isEqualTo(RoleResult.BASE_ROLE);

            verifyNoInteractions(eventPublisher);
        }

        @Test
        void changesNothingWhenAccountLacksTheRole() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(USER_ROLE)));
            when(roleRepo.findByName("ROLE_EDITOR")).thenReturn(Optional.of(EDITOR_ROLE));

            assertThat(service.revoke(USER_ID, "ROLE_EDITOR", "root")).isEqualTo(RoleResult.UNCHANGED);

            verifyNoInteractions(eventPublisher);
        }

        @Test
        void reportsUnknownUserAndRole() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.empty());
            assertThat(service.revoke(USER_ID, "ROLE_EDITOR", "root")).isEqualTo(RoleResult.USER_NOT_FOUND);

            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(USER_ROLE)));
            when(roleRepo.findByName("ROLE_NOPE")).thenReturn(Optional.empty());
            assertThat(service.revoke(USER_ID, "ROLE_NOPE", "root")).isEqualTo(RoleResult.ROLE_NOT_FOUND);
        }
    }

    @Nested
    class Options {

        @Test
        void listsEveryRoleSortedWithWhatCanBeRevoked() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(USER_ROLE, EDITOR_ROLE)));
            when(roleRepo.findAll()).thenReturn(List.of(EDITOR_ROLE, ADMIN_ROLE, USER_ROLE));

            assertThat(service.options(USER_ID, "root")).containsExactly(
                    new RoleOption("ROLE_ADMIN", false, false),
                    new RoleOption("ROLE_EDITOR", true, true),
                    new RoleOption("ROLE_USER", true, false));
        }

        @Test
        void doesNotOfferRevokingTheAdminRoleOfAnyone() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(USER_ROLE, ADMIN_ROLE)));
            when(roleRepo.findAll()).thenReturn(List.of(ADMIN_ROLE));

            assertThat(service.options(USER_ID, "root")).containsExactly(new RoleOption("ROLE_ADMIN", true, false));
        }

        @Test
        void doesNotOfferRevokingYourOwnAdminRole() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user(USER_ROLE, ADMIN_ROLE)));
            when(roleRepo.findAll()).thenReturn(List.of(ADMIN_ROLE));

            assertThat(service.options(USER_ID, "johnny")).containsExactly(new RoleOption("ROLE_ADMIN", true, false));
        }

        @Test
        void isEmptyForUnknownUser() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.empty());

            assertThat(service.options(USER_ID, "root")).isEmpty();
        }
    }
}
