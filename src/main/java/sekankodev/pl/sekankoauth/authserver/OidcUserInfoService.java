package sekankodev.pl.sekankoauth.authserver;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.Strings;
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

/**
 * Builds the /userinfo response from the database instead of copying ID token claims (Spring's default).
 * {@code sub} is always returned; other claims only for the scopes granted to the access token (OIDC Core 5.4).
 */
@Slf4j
@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class OidcUserInfoService {
    private static final String DISCORD_AVATAR_URL = "https://cdn.discordapp.com/avatars/%s/%s.png";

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
     * For Discord accounts the avatar column holds the Discord avatar hash, not a URL.
     */
    private static String pictureUrl(SekankoUser user) {
        String avatar = user.getAvatarUrl();
        if (StringUtils.isBlank(avatar)) {
            return null;
        }
        if (Strings.CI.startsWithAny(avatar, "http://", "https://")) {
            return avatar;
        }
        return user.getDiscordId() != null ? DISCORD_AVATAR_URL.formatted(user.getDiscordId(), avatar) : null;
    }
}
