package sekankodev.pl.sekankoauth.user.event;

/**
 * Published when a pending e-mail address was confirmed and replaced the current one.
 *
 * @param oldEmail the previous address if it was verified (the owner is warned there), otherwise {@code null}
 */
public record EmailChangedEvent(String login, String displayName, String oldEmail, String newEmail) {
}
