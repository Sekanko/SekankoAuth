package sekankodev.pl.sekankoauth.discord.model;

/**
 * Discord account data needed to create a local account.
 *
 * @param verifiedEmail the Discord e-mail only if Discord marked it as verified, otherwise {@code null}
 * @param avatar        the Discord avatar hash (not a URL)
 */
public record DiscordProfile(String id, String username, String globalName, String verifiedEmail, String avatar) {
}
