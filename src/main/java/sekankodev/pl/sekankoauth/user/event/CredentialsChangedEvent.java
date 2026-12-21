package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after the password was changed (on the account page or by a reset link). Other sessions and the tokens
 * of client applications are revoked; the session that made the change stays logged in.
 *
 * @param email    the verified address to notify, {@code null} when the account has none
 * @param viaReset the password was set with a reset link, not on the account page
 */
public record CredentialsChangedEvent(String login, String email, String displayName, boolean viaReset) {
}
