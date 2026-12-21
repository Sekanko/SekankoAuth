package sekankodev.pl.sekankoauth.user.model;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import sekankodev.pl.sekankoauth.role.Role;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class SekankoUserTest {

    @Nested
    class Constructor {

        @Test
        void newUserHasSafeDefaults() {
            SekankoUser user = new SekankoUser();

            assertThat(user.getId()).isNull();
            assertThat(user.isEmailVerified()).isFalse();
            assertThat(user.isEnabled()).isTrue();
            assertThat(user.getRoles()).isNotNull().isEmpty();
        }

        @Test
        void defaultRolesSetIsMutable() {
            SekankoUser user = new SekankoUser();
            Role role = new Role();
            role.setName("ROLE_USER");

            user.getRoles().add(role);

            assertThat(user.getRoles()).containsExactly(role);
        }
    }

    @Nested
    class GetDisplayName {

        @Test
        void prefersNickname() {
            SekankoUser user = new SekankoUser().setUsername("neo_123").setNickname("Neo");

            assertThat(user.getDisplayName()).isEqualTo("Neo");
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {" ", "   ", "\t", "\n"})
        void fallsBackToUsernameWhenNicknameIsBlank(String nickname) {
            SekankoUser user = new SekankoUser().setUsername("neo_123").setNickname(nickname);

            assertThat(user.getDisplayName()).isEqualTo("neo_123");
        }

        @Test
        void isNullWhenNeitherIsSet() {
            assertThat(new SekankoUser().getDisplayName()).isNull();
        }
    }

    @Nested
    class SetEmail {

        @Test
        void normalizesEmail() {
            SekankoUser user = new SekankoUser().setEmail("  John.Doe@Example.COM ");

            assertThat(user.getEmail()).isEqualTo("john.doe@example.com");
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {" ", "\t\n"})
        void blankBecomesNull(String email) {
            SekankoUser user = new SekankoUser().setEmail("old@example.com");

            user.setEmail(email);

            assertThat(user.getEmail()).isNull();
        }

        @Test
        void isChainable() {
            SekankoUser user = new SekankoUser();

            assertThat(user.setEmail("a@b.pl")).isSameAs(user);
        }

        @Test
        void doesNotChangeVerifiedFlag() {
            SekankoUser user = new SekankoUser().setEmail("a@b.pl").setEmailVerified(true);

            user.setEmail("other@b.pl");

            assertThat(user.isEmailVerified()).isTrue();
        }
    }

    @Nested
    class VerifiedEmail {

        @Test
        void returnsVerifiedAddress() {
            assertThat(new SekankoUser().setEmail("a@b.pl").setEmailVerified(true).verifiedEmail()).isEqualTo("a@b.pl");
        }

        @Test
        void isNullForUnverifiedAddress() {
            assertThat(new SekankoUser().setEmail("a@b.pl").verifiedEmail()).isNull();
        }
    }

    @Nested
    class Block {

        @Test
        void disablesAccountAndKeepsReason() {
            Instant at = Instant.parse("2026-12-15T10:00:00Z");

            SekankoUser user = new SekankoUser().block("spam", at);

            assertThat(user.isEnabled()).isFalse();
            assertThat(user.getBlockedReason()).isEqualTo("spam");
            assertThat(user.getBlockedAt()).isEqualTo(at);
        }
    }

    @Nested
    class Unblock {

        @Test
        void enablesAccountAndClearsReason() {
            SekankoUser user = new SekankoUser().block("spam", Instant.now()).unblock();

            assertThat(user.isEnabled()).isTrue();
            assertThat(user.getBlockedReason()).isNull();
            assertThat(user.getBlockedAt()).isNull();
        }
    }
}
