package sekankodev.pl.sekankoauth.discord;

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
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2UserAuthority;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.user.SekankoUser;
import sekankodev.pl.sekankoauth.user.UserRegistrationService;
import sekankodev.pl.sekankoauth.user.dto.DiscordProfile;
import sekankodev.pl.sekankoauth.user.exception.DiscordEmailAlreadyInUseException;

import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DiscordOAuth2ServiceTest {
    private static final String LOCAL_LOGIN = "discord_123456";

    @Mock
    private UserRegistrationService registrationService;
    @Mock
    private DefaultOAuth2UserService delegate;

    @InjectMocks
    private DiscordOAuth2Service service;

    @Captor
    private ArgumentCaptor<DiscordProfile> profile;

    private final OAuth2UserRequest request = mock(OAuth2UserRequest.class);

    /**
     * Attributes as returned by Discord's /users/@me.
     */
    private static Map<String, Object> discordAttributes() {
        Map<String, Object> attributes = new HashMap<>();
        attributes.put("id", "123456");
        attributes.put("username", "neo");
        attributes.put("global_name", "Neo The One");
        attributes.put("email", "Neo@Example.com");
        attributes.put("verified", true);
        attributes.put("avatar", "a1b2c3");
        return attributes;
    }

    /**
     * Not DefaultOAuth2User - that one refuses to be created without its name attribute, and these tests
     * also need users with missing attributes.
     */
    private static OAuth2User discordUser(Map<String, Object> attributes) {
        return new OAuth2User() {
            @Override
            public Map<String, Object> getAttributes() {
                return attributes;
            }

            @Override
            public Collection<? extends GrantedAuthority> getAuthorities() {
                return List.of(new OAuth2UserAuthority(Map.of("id", "123456")));
            }

            @Override
            public String getName() {
                return String.valueOf(attributes.get("id"));
            }
        };
    }

    private static SekankoUser localUser(String... roleNames) {
        SekankoUser user = new SekankoUser().setLogin(LOCAL_LOGIN).setDiscordId("123456");
        for (String name : roleNames) {
            Role role = new Role();
            role.setName(name);
            user.getRoles().add(role);
        }
        return user;
    }

    private void stubDiscord(Map<String, Object> attributes) {
        when(delegate.loadUser(request)).thenReturn(discordUser(attributes));
    }

    private static OAuth2Error errorOf(Throwable thrown) {
        return ((OAuth2AuthenticationException) thrown).getError();
    }

    @Test
    void returnsUserNamedAfterLocalLoginWithLocalRoles() {
        stubDiscord(discordAttributes());
        when(registrationService.findOrRegisterDiscordUser(any())).thenReturn(localUser("ROLE_USER", "ROLE_ADMIN"));

        OAuth2User result = service.loadUser(request);

        assertThat(result.getName()).isEqualTo(LOCAL_LOGIN);
        assertThat(result.<String>getAttribute(DiscordOAuth2Service.LOCAL_LOGIN_ATTRIBUTE)).isEqualTo(LOCAL_LOGIN);
        assertThat(result.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
    }

    @Test
    void keepsDiscordAttributesWithoutModifyingTheOriginal() {
        Map<String, Object> attributes = discordAttributes();
        stubDiscord(attributes);
        when(registrationService.findOrRegisterDiscordUser(any())).thenReturn(localUser("ROLE_USER"));

        OAuth2User result = service.loadUser(request);

        assertThat(result.getAttributes()).containsAllEntriesOf(discordAttributes());
        assertThat(attributes).doesNotContainKey(DiscordOAuth2Service.LOCAL_LOGIN_ATTRIBUTE);
    }

    @Test
    void passesDiscordDataToRegistration() {
        stubDiscord(discordAttributes());
        when(registrationService.findOrRegisterDiscordUser(any())).thenReturn(localUser("ROLE_USER"));

        service.loadUser(request);

        verify(registrationService).findOrRegisterDiscordUser(profile.capture());
        assertThat(profile.getValue())
                .isEqualTo(new DiscordProfile("123456", "neo", "Neo The One", "Neo@Example.com", "a1b2c3"));
    }

    @Test
    void passesNullsForMissingOptionalAttributes() {
        Map<String, Object> attributes = new HashMap<>(Map.of("id", "123456", "username", "neo"));
        stubDiscord(attributes);
        when(registrationService.findOrRegisterDiscordUser(any())).thenReturn(localUser("ROLE_USER"));

        service.loadUser(request);

        verify(registrationService).findOrRegisterDiscordUser(profile.capture());
        assertThat(profile.getValue()).isEqualTo(new DiscordProfile("123456", "neo", null, null, null));
    }

    @Test
    void dropsUnverifiedEmail() {
        Map<String, Object> attributes = discordAttributes();
        attributes.put("verified", false);
        stubDiscord(attributes);
        when(registrationService.findOrRegisterDiscordUser(any())).thenReturn(localUser("ROLE_USER"));

        service.loadUser(request);

        verify(registrationService).findOrRegisterDiscordUser(profile.capture());
        assertThat(profile.getValue().verifiedEmail()).isNull();
    }

    @Test
    void dropsEmailWhenVerifiedFlagIsMissing() {
        Map<String, Object> attributes = discordAttributes();
        attributes.remove("verified");
        stubDiscord(attributes);
        when(registrationService.findOrRegisterDiscordUser(any())).thenReturn(localUser("ROLE_USER"));

        service.loadUser(request);

        verify(registrationService).findOrRegisterDiscordUser(profile.capture());
        assertThat(profile.getValue().verifiedEmail()).isNull();
    }

    @Test
    void returnsUserWithoutAuthoritiesWhenLocalAccountHasNoRoles() {
        stubDiscord(discordAttributes());
        when(registrationService.findOrRegisterDiscordUser(any())).thenReturn(localUser());

        assertThat(service.loadUser(request).getAuthorities()).isEmpty();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void rejectsMissingId(String id) {
        Map<String, Object> attributes = discordAttributes();
        attributes.put("id", id);
        stubDiscord(attributes);

        assertThatThrownBy(() -> service.loadUser(request))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .extracting(DiscordOAuth2ServiceTest::errorOf)
                .extracting(OAuth2Error::getErrorCode)
                .isEqualTo(DiscordErrorCodes.INVALID_USER_INFO);

        verifyNoInteractions(registrationService);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void rejectsMissingUsername(String username) {
        Map<String, Object> attributes = discordAttributes();
        attributes.put("username", username);
        stubDiscord(attributes);

        assertThatThrownBy(() -> service.loadUser(request))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .hasNoCause()
                .extracting(DiscordOAuth2ServiceTest::errorOf)
                .extracting(OAuth2Error::getErrorCode)
                .isEqualTo(DiscordErrorCodes.INVALID_USER_INFO);

        verifyNoInteractions(registrationService);
    }

    @Test
    void mapsEmailInUseToOAuth2Error() {
        stubDiscord(discordAttributes());
        DiscordEmailAlreadyInUseException emailInUse = new DiscordEmailAlreadyInUseException();
        when(registrationService.findOrRegisterDiscordUser(any())).thenThrow(emailInUse);

        assertThatThrownBy(() -> service.loadUser(request))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .hasCause(emailInUse)
                .extracting(DiscordOAuth2ServiceTest::errorOf)
                .satisfies(error -> {
                    assertThat(error.getErrorCode()).isEqualTo(DiscordErrorCodes.EMAIL_IN_USE);
                    assertThat(error.getDescription()).isEqualTo(emailInUse.getMessage());
                });
    }

    @Test
    void mapsConstraintViolationToAccountConflict() {
        stubDiscord(discordAttributes());
        DataIntegrityViolationException conflict = new DataIntegrityViolationException("uk_sekanko_users_username");
        when(registrationService.findOrRegisterDiscordUser(any())).thenThrow(conflict);

        assertThatThrownBy(() -> service.loadUser(request))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .hasCause(conflict)
                .extracting(DiscordOAuth2ServiceTest::errorOf)
                .extracting(OAuth2Error::getErrorCode)
                .isEqualTo(DiscordErrorCodes.ACCOUNT_CONFLICT);
    }

    @Test
    void mapsAnyOtherFailureToLoginFailed() {
        // anything that is not an OAuth2AuthenticationException would end as a 500 page in the filter chain
        stubDiscord(discordAttributes());
        IllegalStateException unexpected = new IllegalStateException("db down");
        when(registrationService.findOrRegisterDiscordUser(any())).thenThrow(unexpected);

        assertThatThrownBy(() -> service.loadUser(request))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .hasCause(unexpected)
                .extracting(DiscordOAuth2ServiceTest::errorOf)
                .satisfies(error -> {
                    assertThat(error.getErrorCode()).isEqualTo(DiscordErrorCodes.LOGIN_FAILED);
                    // internal details must not leak into the error shown to the user
                    assertThat(error.getDescription()).isEqualTo("Discord login failed");
                });
    }

    @Test
    void rejectsDisabledAccount() {
        stubDiscord(discordAttributes());
        when(registrationService.findOrRegisterDiscordUser(any())).thenReturn(localUser("ROLE_USER").setEnabled(false));

        assertThatThrownBy(() -> service.loadUser(request))
                .isInstanceOf(OAuth2AuthenticationException.class)
                // not wrapped as LOGIN_FAILED by the catch-all of registration errors
                .hasNoCause()
                .extracting(DiscordOAuth2ServiceTest::errorOf)
                .satisfies(error -> {
                    assertThat(error.getErrorCode()).isEqualTo(DiscordErrorCodes.ACCOUNT_DISABLED);
                    assertThat(error.getDescription()).isEqualTo("Account is disabled");
                });
    }

    @Test
    void propagatesDiscordFailureUnchanged() {
        OAuth2AuthenticationException discordDown =
                new OAuth2AuthenticationException(new OAuth2Error("invalid_user_info_response"));
        when(delegate.loadUser(request)).thenThrow(discordDown);

        assertThatThrownBy(() -> service.loadUser(request)).isSameAs(discordDown);

        verifyNoInteractions(registrationService);
    }
}
