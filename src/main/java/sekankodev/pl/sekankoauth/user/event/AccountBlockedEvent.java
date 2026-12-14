package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after an administrator blocked the account. All its sessions and tokens of client applications are revoked.
 */
public record AccountBlockedEvent(String login) {
}
