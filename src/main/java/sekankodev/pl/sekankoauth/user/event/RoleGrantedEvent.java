package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after a role was added to an account. Sessions keep their authorities until the next login and tokens
 * get the role at the next token refresh.
 *
 * @param adminLogin who granted it, for the security event log only
 */
public record RoleGrantedEvent(String login, String role, String adminLogin) {
}
