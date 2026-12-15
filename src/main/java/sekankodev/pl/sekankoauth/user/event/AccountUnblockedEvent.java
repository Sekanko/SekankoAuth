package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after an administrator lifted the block of the account.
 *
 * @param adminLogin who unblocked it, for the security event log
 */
public record AccountUnblockedEvent(String login, String adminLogin) {
}
