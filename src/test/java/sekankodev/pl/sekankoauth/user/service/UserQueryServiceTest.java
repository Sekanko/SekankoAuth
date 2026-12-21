package sekankodev.pl.sekankoauth.user.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.common.RetentionProperties;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.user.dto.AccountSummary;
import sekankodev.pl.sekankoauth.user.dto.UserTokenClaims;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserQueryServiceTest {
    private static final UUID USER_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");

    @Mock
    private SekankoUserRepository userRepo;

    @Spy
    private RetentionProperties retention = RetentionProperties.of(Duration.ofDays(7), Duration.ofDays(30), Duration.ofDays(365), Duration.ofDays(7), Duration.ofDays(14));

    @InjectMocks
    private UserQueryService service;

    private static SekankoUser user() {
        return new SekankoUser()
                .setId(USER_ID)
                .setLogin("johnny")
                .setUsername("johnny_b")
                .setPassword("hash");
    }

    private static Role role(String name) {
        Role role = new Role();
        role.setName(name);
        return role;
    }

    @Nested
    class FindTokenClaims {

        @Test
        void returnsIdLoginAndRoleNames() {
            SekankoUser user = user();
            user.getRoles().addAll(Set.of(role("ROLE_USER"), role("ROLE_ADMIN")));
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));

            assertThat(service.findTokenClaims("johnny"))
                    .contains(new UserTokenClaims(USER_ID, "johnny", Set.of("ROLE_USER", "ROLE_ADMIN"), true, false));
        }

        @Test
        void marksDisabledUser() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user().setEnabled(false)));

            assertThat(service.findTokenClaims("johnny"))
                    .hasValueSatisfying(claims -> assertThat(claims.enabled()).isFalse());
        }

        @Test
        void returnsEmptyRolesForUserWithoutRoles() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));

            assertThat(service.findTokenClaims("johnny"))
                    .hasValueSatisfying(claims -> assertThat(claims.roles()).isEmpty());
        }

        @Test
        void isEmptyForUnknownLogin() {
            when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

            assertThat(service.findTokenClaims("ghost")).isEmpty();
        }

        @Test
        void isEmptyForNullLogin() {
            when(userRepo.findByLogin(null)).thenReturn(Optional.empty());

            assertThat(service.findTokenClaims(null)).isEmpty();
        }
    }

    @Nested
    class GetAccountSummary {

        @Test
        void showsEmailThatStillNeedsVerification() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user().setEmail("john@example.com")));

            assertThat(service.getAccountSummary("johnny"))
                    .isEqualTo(new AccountSummary("johnny_b", "john@example.com", null, false, "john@example.com", null, true, false));
        }

        @Test
        void hidesVerifiedEmail() {
            SekankoUser user = user().setEmail("john@example.com").setEmailVerified(true);
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));

            assertThat(service.getAccountSummary("johnny"))
                    .isEqualTo(new AccountSummary("johnny_b", null, null, false, "john@example.com", null, true, false));
        }

        @Test
        void hasNoEmailForAccountWithoutEmail() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));

            assertThat(service.getAccountSummary("johnny").unverifiedEmail()).isNull();
        }

        @Test
        void hasNoEmailWhenFlaggedVerifiedButEmailMissing() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user().setEmailVerified(true)));

            assertThat(service.getAccountSummary("johnny").unverifiedEmail()).isNull();
        }

        @Test
        void prefersNicknameAsDisplayName() {
            when(userRepo.findByLogin("discord_42")).thenReturn(Optional.of(user().setNickname("Neo")));

            assertThat(service.getAccountSummary("discord_42").displayName()).isEqualTo("Neo");
        }

        @Test
        void fallsBackToLoginForUnknownUser() {
            when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

            assertThat(service.getAccountSummary("ghost"))
                    .isEqualTo(AccountSummary.unknown("ghost"));
        }

        @Test
        void handlesNullLogin() {
            when(userRepo.findByLogin(null)).thenReturn(Optional.empty());

            assertThat(service.getAccountSummary(null))
                    .isEqualTo(AccountSummary.unknown(null));
        }
    }

    @Nested
    class IsTermsAcceptanceRequired {
        @BeforeEach
        void setUp() {
            ReflectionTestUtils.setField(service, "termsVersion", "2026-12-15");
        }

        @Test
        void isFalseWhenCurrentVersionWasAccepted() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user().setTermsVersion("2026-12-15")));

            assertThat(service.isTermsAcceptanceRequired("johnny")).isFalse();
        }

        @Test
        void isTrueForOlderVersion() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user().setTermsVersion("2025-01-01")));

            assertThat(service.isTermsAcceptanceRequired("johnny")).isTrue();
        }

        @Test
        void isTrueWhenNothingWasAccepted() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));

            assertThat(service.isTermsAcceptanceRequired("johnny")).isTrue();
        }

        @Test
        void isFalseForUnknownLogin() {
            when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

            assertThat(service.isTermsAcceptanceRequired("ghost")).isFalse();
        }
    }
}
