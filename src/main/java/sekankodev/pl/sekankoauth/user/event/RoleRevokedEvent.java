package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after a role was taken away from an account. Its sessions are ended (their authorities are cached);
 * access tokens already issued keep the role until they expire, refreshed ones no longer have it.
 *
 * @param adminLogin who revoked it, for the security event log only
 */
public record RoleRevokedEvent(String login, String role, String adminLogin) {
}
