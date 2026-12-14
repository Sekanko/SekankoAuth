package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after the account was deleted. All its sessions, tokens of client applications and consents are removed
 * (they refer to the login, not to the user row, so the database does not cascade to them).
 */
public record AccountDeletedEvent(String login) {
}
