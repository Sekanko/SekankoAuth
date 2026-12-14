package sekankodev.pl.sekankoauth.discord;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import sekankodev.pl.sekankoauth.user.SekankoUser;
import sekankodev.pl.sekankoauth.user.UserAuthorities;
import sekankodev.pl.sekankoauth.user.UserRegistrationService;
import sekankodev.pl.sekankoauth.user.dto.DiscordProfile;
import sekankodev.pl.sekankoauth.user.exception.DiscordEmailAlreadyInUseException;

import java.util.HashMap;
import java.util.Map;

/**
 * Loads the Discord user and links it to a local account (created on the first login).
 * <p>
 * Exceptions thrown here must be {@link OAuth2AuthenticationException}s - only those are turned by
 * Spring Security into a redirect to /login?error. Anything else ends up as a 500 error page,
 * because this code runs inside the security filter chain, not in a controller.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DiscordOAuth2Service implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {
    /**
     * Attribute added to the returned {@link OAuth2User}; its value (the local login) becomes the principal name.
     */
    public static final String LOCAL_LOGIN_ATTRIBUTE = "sekanko_login";

    private final UserRegistrationService registrationService;
    private final DefaultOAuth2UserService delegate;

    /**
     * Returns a short-lived {@link OAuth2User} named after the local login, so {@link DiscordLoginSuccessHandler}
     * can swap it for a plain {@code User} before anything is stored in the session or in oauth2_authorization.
     */
    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        OAuth2User discordUser = delegate.loadUser(userRequest);
        DiscordProfile profile = toProfile(discordUser);

        SekankoUser user;
        try {
            user = registrationService.findOrRegisterDiscordUser(profile);
        } catch (DiscordEmailAlreadyInUseException e) {
            throw authError(DiscordErrorCodes.EMAIL_IN_USE, e.getMessage(), e);
        } catch (DataIntegrityViolationException e) {
            log.warn("Discord registration conflict for discordId={}: {}", profile.id(), e.getMostSpecificCause().getMessage());
            throw authError(DiscordErrorCodes.ACCOUNT_CONFLICT, "Could not create account from Discord data", e);
        } catch (RuntimeException e) {
            log.error("Discord login failed for discordId={}", profile.id(), e);
            throw authError(DiscordErrorCodes.LOGIN_FAILED, "Discord login failed", e);
        }

        // checked outside the try block, so the error is not rewrapped as LOGIN_FAILED
        if (!user.isEnabled()) {
            log.info("Discord login rejected: account {} is disabled", user.getLogin());
            throw authError(DiscordErrorCodes.ACCOUNT_DISABLED, "Account is disabled", null);
        }

        Map<String, Object> attributes = new HashMap<>(discordUser.getAttributes());
        attributes.put(LOCAL_LOGIN_ATTRIBUTE, user.getLogin());
        return new DefaultOAuth2User(UserAuthorities.of(user), attributes, LOCAL_LOGIN_ATTRIBUTE);
    }

    private static DiscordProfile toProfile(OAuth2User discordUser) {
        String id = discordUser.getAttribute("id");
        String username = discordUser.getAttribute("username");
        if (StringUtils.isAnyBlank(id, username)) {
            throw authError(DiscordErrorCodes.INVALID_USER_INFO, "Discord did not return required user data (id, username)", null);
        }

        // An unverified Discord e-mail is not proof of ownership: storing it would let anyone squat on
        // someone else's address (unique column) and expose it to clients as email_verified.
        Boolean emailVerified = discordUser.getAttribute("verified");
        String verifiedEmail = Boolean.TRUE.equals(emailVerified) ? discordUser.getAttribute("email") : null;

        return new DiscordProfile(
                id,
                username,
                discordUser.getAttribute("global_name"),
                verifiedEmail,
                discordUser.getAttribute("avatar")
        );
    }

    private static OAuth2AuthenticationException authError(String code, String description, Throwable cause) {
        OAuth2Error error = new OAuth2Error(code, description, null);
        return cause == null
                ? new OAuth2AuthenticationException(error)
                : new OAuth2AuthenticationException(error, cause);
    }
}
