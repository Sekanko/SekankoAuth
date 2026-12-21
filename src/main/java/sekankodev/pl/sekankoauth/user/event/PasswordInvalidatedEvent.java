package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after an administrator replaced the password of an account with an unknown one, so the user can get back
 * in only through a mailed reset link. No notification to the user: the reset e-mail says what happened.
 *
 * @param actor the administrator
 */
public record PasswordInvalidatedEvent(String login, String actor) {
}
