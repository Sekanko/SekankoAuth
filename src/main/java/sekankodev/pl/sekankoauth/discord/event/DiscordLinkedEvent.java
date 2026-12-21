package sekankodev.pl.sekankoauth.discord.event;

/**
 * Published after a Discord account was linked to a local account.
 *
 * @param email the verified address to notify, {@code null} when the account has none
 */
public record DiscordLinkedEvent(String login, String email, String displayName) {
}
