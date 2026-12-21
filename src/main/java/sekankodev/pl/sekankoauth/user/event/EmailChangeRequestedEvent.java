package sekankodev.pl.sekankoauth.user.event;

/**
 * Published when a new e-mail address was requested on the account page (not yet confirmed). Used for the
 * security event log only.
 */
public record EmailChangeRequestedEvent(String login, String newEmail) {
}
