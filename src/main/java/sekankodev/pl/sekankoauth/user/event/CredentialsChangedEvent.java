package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after the password was changed (on the account page or by a reset link). Other sessions and the tokens
 * of client applications are revoked; the session that made the change stays logged in.
 */
public record CredentialsChangedEvent(String login) {
}
