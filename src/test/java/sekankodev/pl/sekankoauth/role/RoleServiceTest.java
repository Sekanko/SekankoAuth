package sekankodev.pl.sekankoauth.role;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RoleServiceTest {
    private static final String BASE_ROLE = "ROLE_USER";
    private static final String ADMIN_ROLE = "ROLE_ADMIN";

    @Mock
    private RoleRepository roleRepository;

    @InjectMocks
    private RoleService service;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(service, "baseRole", BASE_ROLE);
        ReflectionTestUtils.setField(service, "adminRole", ADMIN_ROLE);
    }

    private static Role role(String name) {
        Role role = new Role();
        role.setName(name);
        return role;
    }

    @Nested
    class GetBaseRole {

        @Test
        void returnsConfiguredRole() {
            Role role = role(BASE_ROLE);
            when(roleRepository.findByName(BASE_ROLE)).thenReturn(Optional.of(role));

            assertThat(service.getBaseRole()).isSameAs(role);
        }

        @Test
        void throwsWhenRoleIsMissingInDatabase() {
            when(roleRepository.findByName(BASE_ROLE)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.getBaseRole())
                    .isInstanceOf(RoleNotFoundException.class)
                    .hasMessage("Role with name ROLE_USER not found");
        }

        @Test
        void usesConfiguredNameNotAHardcodedOne() {
            ReflectionTestUtils.setField(service, "baseRole", "ROLE_MEMBER");
            Role role = role("ROLE_MEMBER");
            when(roleRepository.findByName("ROLE_MEMBER")).thenReturn(Optional.of(role));

            assertThat(service.getBaseRole()).isSameAs(role);
            verify(roleRepository).findByName("ROLE_MEMBER");
        }

        @Test
        void throwsWhenRoleNameIsNotConfigured() {
            ReflectionTestUtils.setField(service, "baseRole", null);
            when(roleRepository.findByName(null)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.getBaseRole())
                    .isInstanceOf(RoleNotFoundException.class)
                    .hasMessage("Role with name null not found");
        }

        @Test
        void propagatesRepositoryFailure() {
            DataAccessResourceFailureException dbDown = new DataAccessResourceFailureException("db down");
            when(roleRepository.findByName(BASE_ROLE)).thenThrow(dbDown);

            assertThatThrownBy(() -> service.getBaseRole()).isSameAs(dbDown);
        }
    }

    @Nested
    class GetAdminRole {

        @Test
        void returnsConfiguredRole() {
            Role role = role(ADMIN_ROLE);
            when(roleRepository.findByName(ADMIN_ROLE)).thenReturn(Optional.of(role));

            assertThat(service.getAdminRole()).isSameAs(role);
        }

        @Test
        void throwsWhenRoleIsMissingInDatabase() {
            when(roleRepository.findByName(ADMIN_ROLE)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.getAdminRole())
                    .isInstanceOf(RoleNotFoundException.class)
                    .hasMessage("Role with name ROLE_ADMIN not found");
        }

        @Test
        void doesNotFallBackToBaseRole() {
            when(roleRepository.findByName(ADMIN_ROLE)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.getAdminRole()).isInstanceOf(RoleNotFoundException.class);
            verify(roleRepository, never()).findByName(BASE_ROLE);
        }
    }
}
