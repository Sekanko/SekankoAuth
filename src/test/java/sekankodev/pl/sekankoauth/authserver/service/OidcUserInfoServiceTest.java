package sekankodev.pl.sekankoauth.authserver.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.StandardClaimNames;
import sekankodev.pl.sekankoauth.common.RetentionProperties;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OidcUserInfoServiceTest {
    private static final UUID USER_ID = UUID.fromString("77777777-7777-7777-7777-777777777777");
    private static final Set<String> ALL_SCOPES = Set.of(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL);

    @Mock
    private SekankoUserRepository userRepo;

    @Spy
    private RetentionProperties retention = RetentionProperties.of(Duration.ofDays(7), Duration.ofDays(30), Duration.ofDays(365), Duration.ofDays(7), Duration.ofDays(14));

    @InjectMocks
    private OidcUserInfoService service;

    private static SekankoUser localUser() {
        return new SekankoUser()
                .setId(USER_ID)
                .setLogin("johnny")
                .setUsername("johnny_b")
                .setEmail("john@example.com");
    }

    private OidcUserInfo loadUserInfo(SekankoUser user, Set<String> scopes) {
        when(userRepo.findByLogin(user.getLogin())).thenReturn(Optional.of(user));
        return service.loadUserInfo(user.getLogin(), scopes);
    }

    @Test
    void alwaysReturnsUserIdAsSubject() {
        OidcUserInfo userInfo = loadUserInfo(localUser(), Set.of(OidcScopes.OPENID));

        assertThat(userInfo.getClaims()).containsOnlyKeys(StandardClaimNames.SUB);
        assertThat(userInfo.getSubject()).isEqualTo(USER_ID.toString());
    }

    @Test
    void returnsOnlySubjectWithoutScopes() {
        assertThat(loadUserInfo(localUser(), Set.of()).getClaims()).containsOnlyKeys(StandardClaimNames.SUB);
    }

    @Test
    void ignoresUnknownScopes() {
        assertThat(loadUserInfo(localUser(), Set.of("roles", "admin")).getClaims()).containsOnlyKeys(StandardClaimNames.SUB);
    }

    @Test
    void returnsAllClaimsForAllScopes() {
        SekankoUser user = localUser()
                .setNickname("Johnny")
                .setDiscordId("123456")
                .setDiscordAvatarHash("a1b2c3")
                .setEmailVerified(true);

        OidcUserInfo userInfo = loadUserInfo(user, ALL_SCOPES);

        assertThat(userInfo.getSubject()).isEqualTo(USER_ID.toString());
        assertThat(userInfo.getPreferredUsername()).isEqualTo("johnny_b");
        assertThat(userInfo.getFullName()).isEqualTo("Johnny");
        assertThat(userInfo.getNickName()).isEqualTo("Johnny");
        assertThat(userInfo.getPicture()).isEqualTo("https://cdn.discordapp.com/avatars/123456/a1b2c3.png");
        assertThat(userInfo.getEmail()).isEqualTo("john@example.com");
        assertThat(userInfo.getEmailVerified()).isTrue();
    }

    @Test
    void profileScopeDoesNotExposeEmail() {
        OidcUserInfo userInfo = loadUserInfo(localUser(), Set.of(OidcScopes.OPENID, OidcScopes.PROFILE));

        assertThat(userInfo.getClaims())
                .containsKeys(StandardClaimNames.PREFERRED_USERNAME, StandardClaimNames.NAME)
                .doesNotContainKeys(StandardClaimNames.EMAIL, StandardClaimNames.EMAIL_VERIFIED);
    }

    @Test
    void emailScopeDoesNotExposeProfile() {
        OidcUserInfo userInfo = loadUserInfo(localUser().setNickname("Johnny"), Set.of(OidcScopes.OPENID, OidcScopes.EMAIL));

        assertThat(userInfo.getClaims())
                .containsOnlyKeys(StandardClaimNames.SUB, StandardClaimNames.EMAIL, StandardClaimNames.EMAIL_VERIFIED);
    }

    @Test
    void nameFallsBackToUsernameWithoutNickname() {
        OidcUserInfo userInfo = loadUserInfo(localUser(), ALL_SCOPES);

        assertThat(userInfo.getFullName()).isEqualTo("johnny_b");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void omitsBlankNickname(String nickname) {
        OidcUserInfo userInfo = loadUserInfo(localUser().setNickname(nickname), ALL_SCOPES);

        assertThat(userInfo.getClaims()).doesNotContainKey(StandardClaimNames.NICKNAME);
    }

    @Test
    void reportsUnverifiedEmail() {
        OidcUserInfo userInfo = loadUserInfo(localUser(), ALL_SCOPES);

        assertThat(userInfo.getEmail()).isEqualTo("john@example.com");
        assertThat(userInfo.getEmailVerified()).isFalse();
    }

    @Test
    void omitsEmailClaimsForAccountWithoutEmail() {
        OidcUserInfo userInfo = loadUserInfo(localUser().setEmail(null), ALL_SCOPES);

        assertThat(userInfo.getClaims()).doesNotContainKeys(StandardClaimNames.EMAIL, StandardClaimNames.EMAIL_VERIFIED);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void omitsPictureWithoutAvatar(String avatar) {
        OidcUserInfo userInfo = loadUserInfo(localUser().setDiscordId("123456").setDiscordAvatarHash(avatar), ALL_SCOPES);

        assertThat(userInfo.getClaims()).doesNotContainKey(StandardClaimNames.PICTURE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://example.com/a.png", "http://example.com/a.png", "HTTPS://EXAMPLE.COM/A.PNG"})
    void omitsPictureForUrlStoredInsteadOfAvatarHash(String avatarUrl) {
        OidcUserInfo userInfo = loadUserInfo(localUser().setDiscordId("123456").setDiscordAvatarHash(avatarUrl), ALL_SCOPES);

        assertThat(userInfo.getClaims()).doesNotContainKey(StandardClaimNames.PICTURE);
    }

    @ParameterizedTest
    @CsvSource({
            "123456, a1b2c3,      https://cdn.discordapp.com/avatars/123456/a1b2c3.png",
            "987654, a_animated,  https://cdn.discordapp.com/avatars/987654/a_animated.gif"
    })
    void buildsDiscordCdnUrlFromAvatarHash(String discordId, String avatarHash, String expectedUrl) {
        OidcUserInfo userInfo = loadUserInfo(localUser().setDiscordId(discordId).setDiscordAvatarHash(avatarHash), ALL_SCOPES);

        assertThat(userInfo.getPicture()).isEqualTo(expectedUrl);
    }

    @Test
    void omitsPictureForAvatarHashWithoutDiscordId() {
        OidcUserInfo userInfo = loadUserInfo(localUser().setDiscordAvatarHash("a1b2c3"), ALL_SCOPES);

        assertThat(userInfo.getClaims()).doesNotContainKey(StandardClaimNames.PICTURE);
    }

    @Test
    void rejectsTokenOfDeletedUser() {
        when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.loadUserInfo("ghost", ALL_SCOPES))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .satisfies(e -> {
                    var error = ((OAuth2AuthenticationException) e).getError();
                    assertThat(error.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_TOKEN);
                    assertThat(error.getDescription()).isEqualTo("User no longer exists");
                });
    }

    @Test
    void rejectsNullLogin() {
        when(userRepo.findByLogin(null)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.loadUserInfo(null, ALL_SCOPES))
                .isInstanceOf(OAuth2AuthenticationException.class);
    }

    @Test
    void throwsOnNullScopes() {
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(localUser()));

        assertThatNullPointerException().isThrownBy(() -> service.loadUserInfo("johnny", null));
    }

    @Test
    void rejectsDisabledUser() {
        when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(localUser().setEnabled(false)));

        assertThatThrownBy(() -> service.loadUserInfo("johnny", ALL_SCOPES))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class, ex -> {
                    assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_TOKEN);
                    assertThat(ex.getError().getDescription()).isEqualTo("Account is disabled");
                });
    }
}
