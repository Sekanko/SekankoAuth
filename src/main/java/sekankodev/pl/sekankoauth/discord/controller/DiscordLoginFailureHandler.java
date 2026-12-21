package sekankodev.pl.sekankoauth.discord.controller;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.discord.model.DiscordErrorCodes;
import sekankodev.pl.sekankoauth.discord.model.DiscordLinkRequest;

import java.io.IOException;

/**
 * A failed Discord login goes to /login?error. A failed linking ({@link DiscordLinkRequest}) goes back to /account
 * with the reason instead: the user is still logged in there (a failed login does not touch the saved session).
 */
@Component
public class DiscordLoginFailureHandler extends SimpleUrlAuthenticationFailureHandler {
    public DiscordLoginFailureHandler() {
        super("/login?error");
    }

    @Override
    public void onAuthenticationFailure(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException exception
    ) throws IOException, ServletException {
        if (!DiscordLinkRequest.finish(request)) {
            super.onAuthenticationFailure(request, response, exception);
            return;
        }
        DiscordLinkFlash.save(request, response, linkErrorMessage(exception), false);
        getRedirectStrategy().sendRedirect(request, response, DiscordLinkFlash.ACCOUNT_URL);
    }

    static String linkErrorMessage(AuthenticationException exception) {
        String code = exception instanceof OAuth2AuthenticationException oauth ? oauth.getError().getErrorCode() : null;
        return switch (code) {
            case DiscordErrorCodes.LINK_DISCORD_IN_USE -> "account.discord.error.discordInUse";
            case DiscordErrorCodes.LINK_OTHER_DISCORD_LINKED -> "account.discord.error.otherLinked";
            case DiscordErrorCodes.LINK_NOT_SUPPORTED -> "account.discord.error.notSupported";
            case DiscordErrorCodes.ACCOUNT_DISABLED -> "login.error.accountInactive";
            case OAuth2ErrorCodes.ACCESS_DENIED -> "account.discord.error.cancelled";
            case null, default -> "account.discord.error.failed";
        };
    }
}
