package sekankodev.pl.sekankoauth.authserver;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.user.SekankoUser;
import sekankodev.pl.sekankoauth.user.SekankoUserRepository;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Builds the /userinfo response from the database instead of copying ID token claims (Spring's default).
 * {@code sub} is always returned; other claims only for the scopes granted to the access token (OIDC Core 5.4).
 */
@Slf4j
@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class OidcUserInfoService {
    private static final String DISCORD_AVATAR_URL = "https://cdn.discordapp.com/avatars/%s/%s.%s";
    /**
     * Discord marks animated avatars with this hash prefix; they are served as GIF.
     */
    private static final String ANIMATED_AVATAR_PREFIX = "a_";
    /**
     * Discord avatar hashes are hex, with the {@code a_} prefix for animated ones; anything else (e.g. a URL)
     * must not be pasted into the CDN URL.
     */
    private static final Pattern AVATAR_HASH = Pattern.compile("[A-Za-z0-9_]+");

    private final SekankoUserRepository userRepo;

    @Value("${sekanko.mail.verification.grace-period}")
    private Duration verificationGracePeriod;

    public OidcUserInfo loadUserInfo(String login, Set<String> scopes) {
        SekankoUser user = userRepo.findByLogin(login).orElseThrow(() -> {
            log.warn("User '{}' from a valid access token no longer exists", login);
            return new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "User no longer exists", null));
        });
        if (!user.isEnabled()) {
            // access tokens issued before the account was disabled stay valid until they expire
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "Account is disabled", null));
        }
        if (user.isEmailVerificationOverdue(verificationGracePeriod, Instant.now())) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "E-mail address verification required", null));
        }

        OidcUserInfo.Builder userInfo = OidcUserInfo.builder()
                .subject(user.getId().toString());

        if (scopes.contains(OidcScopes.PROFILE)) {
            userInfo.preferredUsername(user.getUsername())
                    .name(user.getDisplayName());
            if (StringUtils.isNotBlank(user.getNickname())) {
                userInfo.nickname(user.getNickname());
            }
            String picture = pictureUrl(user);
            if (picture != null) {
                userInfo.picture(picture);
            }
        }

        if (scopes.contains(OidcScopes.EMAIL) && user.getEmail() != null) {
            userInfo.email(user.getEmail())
                    .emailVerified(user.isEmailVerified());
        }

        return userInfo.build();
    }

    /**
     * Built from the Discord avatar hash; {@code null} when there is none (no avatar, Discord not linked,
     * or a value that is not an avatar hash).
     */
    private static String pictureUrl(SekankoUser user) {
        String hash = user.getDiscordAvatarHash();
        if (hash == null || !AVATAR_HASH.matcher(hash).matches() || user.getDiscordId() == null) {
            return null;
        }
        String extension = hash.startsWith(ANIMATED_AVATAR_PREFIX) ? "gif" : "png";
        return DISCORD_AVATAR_URL.formatted(user.getDiscordId(), hash, extension);
    }
}
