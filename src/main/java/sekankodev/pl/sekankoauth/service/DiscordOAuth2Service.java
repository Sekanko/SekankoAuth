package sekankodev.pl.sekankoauth.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import sekankodev.pl.sekankoauth.exceptions.DiscordEmailAlreadyInUseException;

import java.util.Map;

/**
 * Exceptions thrown here must be {@link OAuth2AuthenticationException}s - only those are turned by
 * Spring Security into a redirect to /login?error. Anything else ends up as a 500 error page,
 * because this code runs inside the security filter chain, not in a controller.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DiscordOAuth2Service implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {
    public static final String INVALID_USER_INFO = "discord_invalid_user_info";
    public static final String EMAIL_IN_USE = "discord_email_in_use";
    public static final String ACCOUNT_CONFLICT = "discord_account_conflict";
    public static final String LOGIN_FAILED = "discord_login_failed";

    private final SekankoUserDetailService userDetailsService;
    private final DefaultOAuth2UserService delegate;

    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        OAuth2User oAuth2User = delegate.loadUser(userRequest);
        Map<String, Object> attributes = oAuth2User.getAttributes();

        String id = oAuth2User.getAttribute("id");
        String username = oAuth2User.getAttribute("username");
        String global_name = oAuth2User.getAttribute("global_name");
        String email = oAuth2User.getAttribute("email");
        Boolean emailVerified = oAuth2User.getAttribute("verified");
        String avatar = oAuth2User.getAttribute("avatar");

        if (StringUtils.isAnyBlank(id, username)) {
            throw authError(INVALID_USER_INFO, "Discord did not return required user data (id, username)", null);
        }

        // An unverified Discord e-mail is not proof of ownership: storing it would let anyone squat on
        // someone else's address (unique column) and expose it to clients as email_verified.
        String verifiedEmail = Boolean.TRUE.equals(emailVerified) ? email : null;

        try {
            return userDetailsService.loadOrRegisterFromDiscord(id, username, global_name, verifiedEmail, avatar, attributes);
        } catch (DiscordEmailAlreadyInUseException e) {
            throw authError(EMAIL_IN_USE, e.getMessage(), e);
        } catch (DataIntegrityViolationException e) {
            log.warn("Discord registration conflict for discordId={}: {}", id, e.getMostSpecificCause().getMessage());
            throw authError(ACCOUNT_CONFLICT, "Could not create account from Discord data", e);
        } catch (RuntimeException e) {
            log.error("Discord login failed for discordId={}", id, e);
            throw authError(LOGIN_FAILED, "Discord login failed", e);
        }
    }

    private static OAuth2AuthenticationException authError(String code, String description, Throwable cause) {
        OAuth2Error error = new OAuth2Error(code, description, null);
        return cause == null
                ? new OAuth2AuthenticationException(error)
                : new OAuth2AuthenticationException(error, cause);
    }
}
