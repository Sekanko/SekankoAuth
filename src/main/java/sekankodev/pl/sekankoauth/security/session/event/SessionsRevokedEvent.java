package sekankodev.pl.sekankoauth.security.session.event;

/**
 * Published after login sessions of an account were expired by the user or an administrator. Not tied to a transaction.
 *
 * @param scope short description of what was revoked, e.g. "everywhere" or "other sessions: 2"
 * @param actor who did it; for the security event log only, never part of the data exported to the user
 */
public record SessionsRevokedEvent(String login, String scope, String actor) {
}
