package sekankodev.pl.sekankoauth.discord.event;

/**
 * Published after the Discord account was unlinked from a local account.
 *
 * @param email the verified address to notify, {@code null} when the account has none
 */
public record DiscordUnlinkedEvent(String login, String email, String displayName) {
}
