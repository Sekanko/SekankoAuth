package sekankodev.pl.sekankoauth.discord.model;

/**
 * {@link org.springframework.security.oauth2.core.OAuth2Error} codes of failed Discord logins,
 * mapped to messages on the login page (or on the account page, when linking).
 */
public final class DiscordErrorCodes {
    public static final String INVALID_USER_INFO = "discord_invalid_user_info";
    public static final String EMAIL_IN_USE = "discord_email_in_use";
    public static final String ACCOUNT_CONFLICT = "discord_account_conflict";
    public static final String LOGIN_FAILED = "discord_login_failed";
    public static final String MISSING_LOCAL_LOGIN = "discord_missing_local_login";
    public static final String ACCOUNT_DISABLED = "discord_account_disabled";
    public static final String LINK_DISCORD_IN_USE = "discord_link_discord_in_use";
    public static final String LINK_OTHER_DISCORD_LINKED = "discord_link_other_discord_linked";
    public static final String LINK_NOT_SUPPORTED = "discord_link_not_supported";

    private DiscordErrorCodes() {
    }
}
