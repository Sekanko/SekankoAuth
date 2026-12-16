package sekankodev.pl.sekankoauth.discord.service;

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
import sekankodev.pl.sekankoauth.discord.controller.DiscordLoginSuccessHandler;
import sekankodev.pl.sekankoauth.discord.exception.DiscordEmailAlreadyInUseException;
import sekankodev.pl.sekankoauth.discord.model.DiscordErrorCodes;
import sekankodev.pl.sekankoauth.discord.model.DiscordLinkRequest;
import sekankodev.pl.sekankoauth.discord.model.DiscordProfile;
import sekankodev.pl.sekankoauth.discord.service.DiscordAccountService.LinkResult;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.model.UserAuthorities;

import java.util.HashMap;
import java.util.Map;

/**
 * Loads the Discord user and finds its local account (created on the first login), or - when the logged-in user
 * started linking on /account ({@link DiscordLinkRequest}) - links it to the logged-in account.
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
    /**
     * Attribute added to the returned {@link OAuth2User} when the login linked Discord to the logged-in account
     * ({@link DiscordLinkRequest}).
     */
    public static final String LINKED_ATTRIBUTE = "sekanko_linked";

    private final DiscordAccountService accountService;
    private final DefaultOAuth2UserService delegate;

    /**
     * Returns a short-lived {@link OAuth2User} named after the local login, so {@link DiscordLoginSuccessHandler}
     * can swap it for a plain {@code User} before anything is stored in the session or in oauth2_authorization.
     */
    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        OAuth2User discordUser = delegate.loadUser(userRequest);
        DiscordProfile profile = toProfile(discordUser);
        String loginToLink = DiscordLinkRequest.loginToLink().orElse(null);

        SekankoUser user;
        try {
            user = loginToLink != null
                    ? link(loginToLink, profile)
                    : accountService.findOrRegisterDiscordUser(profile);
        } catch (OAuth2AuthenticationException e) {
            throw e;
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
        if (loginToLink != null) {
            attributes.put(LINKED_ATTRIBUTE, true);
        }
        return new DefaultOAuth2User(UserAuthorities.of(user), attributes, LOCAL_LOGIN_ATTRIBUTE);
    }

    private SekankoUser link(String login, DiscordProfile profile) {
        LinkResult result = accountService.link(login, profile);
        return switch (result.status()) {
            case LINKED -> result.user();
            case DISCORD_IN_USE -> throw authError(DiscordErrorCodes.LINK_DISCORD_IN_USE,
                    "Discord account is already linked to another account", null);
            case OTHER_DISCORD_LINKED -> throw authError(DiscordErrorCodes.LINK_OTHER_DISCORD_LINKED,
                    "Account is already linked to another Discord account", null);
            case NOT_SUPPORTED -> throw authError(DiscordErrorCodes.LINK_NOT_SUPPORTED,
                    "Account cannot be linked to Discord", null);
        };
    }

    private static DiscordProfile toProfile(OAuth2User discordUser) {
        String id = discordUser.getAttribute("id");
        String username = discordUser.getAttribute("username");
        if (StringUtils.isAnyBlank(id, username)) {
            throw authError(DiscordErrorCodes.INVALID_USER_INFO, "Discord did not return required user data (id, username)", null);
        }

        // An unverified Discord e-mail is not proof of ownership: storing it as verified would let anyone take
        // someone else's address and expose it to clients as email_verified.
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
