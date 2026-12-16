package sekankodev.pl.sekankoauth.auth;

import org.springframework.security.authentication.AccountExpiredException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import sekankodev.pl.sekankoauth.discord.model.DiscordErrorCodes;
import sekankodev.pl.sekankoauth.security.ratelimit.LoginTemporarilyLockedException;

/**
 * Maps the authentication exception saved by Spring Security (on redirect to /login?error)
 * to a message key from messages.properties. Messages never reveal whether a given login exists.
 */
public final class LoginErrorMessages {
    private static final String GENERIC = "login.error.generic";

    private LoginErrorMessages() {
    }

    public static String resolve(AuthenticationException ex) {
        return switch (ex) {
            case null -> GENERIC;
            case OAuth2AuthenticationException oauth -> resolveOAuth2(oauth.getError().getErrorCode());
            case BadCredentialsException _, UsernameNotFoundException _ -> "login.error.badCredentials";
            // before LockedException, its superclass
            case LoginTemporarilyLockedException _ -> "login.error.tooManyAttempts";
            case DisabledException _, LockedException _, AccountExpiredException _ -> "login.error.accountInactive";
            case CredentialsExpiredException _ -> "login.error.credentialsExpired";
            default -> GENERIC;
        };
    }

    private static String resolveOAuth2(String errorCode) {
        return switch (errorCode) {
            case DiscordErrorCodes.EMAIL_IN_USE -> "login.error.discord.emailInUse";
            case DiscordErrorCodes.INVALID_USER_INFO -> "login.error.discord.invalidUserInfo";
            case DiscordErrorCodes.ACCOUNT_CONFLICT -> "login.error.discord.accountConflict";
            case DiscordErrorCodes.ACCOUNT_DISABLED -> "login.error.accountInactive";
            case OAuth2ErrorCodes.ACCESS_DENIED -> "login.error.discord.cancelled";
            case null, default -> "login.error.discord.failed";
        };
    }
}
