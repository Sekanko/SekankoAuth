package sekankodev.pl.sekankoauth.authserver.event;

/**
 * Published after the access of a client application was taken back from an account.
 *
 * @param actor who did it (the user itself); for the security event log only
 */
public record ClientAccessRevokedEvent(String login, String clientId, String actor) {
}
