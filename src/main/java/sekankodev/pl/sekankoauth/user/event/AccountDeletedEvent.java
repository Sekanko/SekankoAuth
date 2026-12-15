package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after the account was deleted. All its sessions, tokens of client applications and consents are removed
 * (they refer to the login, not to the user row, so the database does not cascade to them).
 *
 * @param email       the verified address to notify, captured before the deletion (the row is gone after the commit),
 *                    {@code null} when the account had none
 * @param displayName captured for the same reason
 */
public record AccountDeletedEvent(String login, String email, String displayName) {
}
