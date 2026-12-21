package sekankodev.pl.sekankoauth.user.model;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import sekankodev.pl.sekankoauth.role.Role;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UserAuthoritiesTest {

    private static Role role(String name) {
        Role role = new Role();
        role.setName(name);
        return role;
    }

    private static SekankoUser userWithRoles(Role... roles) {
        SekankoUser user = new SekankoUser();
        user.getRoles().addAll(List.of(roles));
        return user;
    }

    @Nested
    class Of {

        @Test
        void mapsEveryRoleToAnAuthority() {
            SekankoUser user = userWithRoles(role("ROLE_USER"), role("ROLE_ADMIN"));

            assertThat(UserAuthorities.of(user))
                    .extracting(GrantedAuthority::getAuthority)
                    .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
        }

        @Test
        void returnsSimpleGrantedAuthorities() {
            assertThat(UserAuthorities.of(userWithRoles(role("ROLE_USER"))))
                    .containsExactly(new SimpleGrantedAuthority("ROLE_USER"));
        }

        @Test
        void returnsEmptyListForUserWithoutRoles() {
            assertThat(UserAuthorities.of(new SekankoUser())).isEmpty();
        }

        @Test
        void resultIsUnmodifiable() {
            List<GrantedAuthority> authorities = UserAuthorities.of(userWithRoles(role("ROLE_USER")));

            assertThatThrownBy(() -> authorities.add(new SimpleGrantedAuthority("ROLE_ADMIN")))
                    .isInstanceOf(UnsupportedOperationException.class);
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"  "})
        void rejectsRoleWithoutName(String name) {
            SekankoUser user = userWithRoles(role(name));

            assertThatIllegalArgumentException().isThrownBy(() -> UserAuthorities.of(user));
        }

        @Test
        void throwsOnNullUser() {
            assertThatNullPointerException().isThrownBy(() -> UserAuthorities.of(null));
        }
    }

    @Nested
    class RoleNames {

        @Test
        void returnsNamesOfAllRoles() {
            SekankoUser user = userWithRoles(role("ROLE_USER"), role("ROLE_ADMIN"));

            assertThat(UserAuthorities.roleNames(user)).containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
        }

        @Test
        void returnsEmptySetForUserWithoutRoles() {
            assertThat(UserAuthorities.roleNames(new SekankoUser())).isEmpty();
        }

        @Test
        void deduplicatesNames() {
            // Role has no equals(), so two detached instances with the same name are both kept in the user's set
            SekankoUser user = userWithRoles(role("ROLE_USER"), role("ROLE_USER"));

            assertThat(UserAuthorities.roleNames(user)).containsExactly("ROLE_USER");
        }

        @Test
        void throwsOnNullUser() {
            assertThatNullPointerException().isThrownBy(() -> UserAuthorities.roleNames(null));
        }
    }
}
